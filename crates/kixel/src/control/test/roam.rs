use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::task::{Context, Poll};

#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkState {
    candidates: Vec<lan::Candidate>,
    route: Option<IpAddr>,
}

struct Network {
    state: watch::Sender<NetworkState>,
    seen: watch::Sender<u64>,
    detects: AtomicU64,
    fail_detects: AtomicU64,
    watchers: Mutex<Vec<mpsc::UnboundedSender<()>>>,
    watched_before_first_detect: AtomicBool,
}

struct NetworkWatcher {
    rx: mpsc::UnboundedReceiver<()>,
}

impl lan::Watcher for NetworkWatcher {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(())) => {
                // Coalesce bursts just like the OS socket watcher.
                while self.rx.try_recv().is_ok() {}
                Poll::Ready(())
            }
            Poll::Ready(None) => Poll::Pending,
            Poll::Pending => Poll::Pending,
        }
    }
}

fn cand(ip_str: &str, interface: &str, local_bridge: bool) -> lan::Candidate {
    lan::Candidate {
        ip: ip(ip_str),
        interface: interface.to_owned(),
        local_bridge,
    }
}

fn lan_cand(addr: IpAddr, interface: &str) -> lan::Candidate {
    lan::Candidate {
        ip: addr,
        interface: interface.to_owned(),
        local_bridge: false,
    }
}

fn bridge_cand(addr: IpAddr, interface: &str) -> lan::Candidate {
    lan::Candidate {
        ip: addr,
        interface: interface.to_owned(),
        local_bridge: true,
    }
}

impl Network {
    fn from_candidates(candidates: Vec<lan::Candidate>, route: Option<IpAddr>) -> Arc<Self> {
        Arc::new(Self {
            state: watch::channel(NetworkState { candidates, route }).0,
            seen: watch::channel(0).0,
            detects: AtomicU64::new(0),
            fail_detects: AtomicU64::new(0),
            watchers: Mutex::new(Vec::new()),
            watched_before_first_detect: AtomicBool::new(false),
        })
    }

    fn new(ips: &[IpAddr], route: Option<IpAddr>) -> Arc<Self> {
        let candidates = ips
            .iter()
            .enumerate()
            .map(|(idx, addr)| lan_cand(*addr, &format!("eth{idx}")))
            .collect();
        Self::from_candidates(candidates, route)
    }

    fn notify(&self) {
        let mut watchers = self.watchers.lock().unwrap();
        watchers.retain(|tx| tx.send(()).is_ok());
    }

    fn set_silent(&self, candidates: Vec<lan::Candidate>, route: Option<IpAddr>) {
        self.state.send_replace(NetworkState { candidates, route });
    }

    async fn update(&self, candidates: Vec<lan::Candidate>, route: Option<IpAddr>) {
        let mut seen = self.seen.subscribe();
        let before = *seen.borrow_and_update();
        self.set_silent(candidates, route);
        self.notify();
        timeout(WAIT, seen.wait_for(|count| *count > before))
            .await
            .unwrap()
            .unwrap();
    }

    async fn trigger_redetect(&self) {
        let mut seen = self.seen.subscribe();
        let before = *seen.borrow_and_update();
        self.notify();
        timeout(WAIT, seen.wait_for(|count| *count > before))
            .await
            .unwrap()
            .unwrap();
    }

    async fn change(&self, ips: &[IpAddr]) {
        let route = self.state.borrow().route;
        let candidates = ips
            .iter()
            .enumerate()
            .map(|(idx, addr)| lan_cand(*addr, &format!("eth{idx}")))
            .collect();
        self.update(candidates, route).await;
    }
}

impl lan::Detector for Network {
    fn detect(&self, _: IpAddr) -> Result<lan::Candidates> {
        let count = self.detects.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen.send_replace(count);
        if self
            .fail_detects
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            anyhow::bail!("simulated transient getifaddrs failure (EMFILE)");
        }
        let state = self.state.borrow().clone();
        Ok(lan::Candidates {
            addresses: state.candidates,
            route: state.route,
        })
    }

    fn watch(&self) -> Result<Box<dyn lan::Watcher>> {
        if self.detects.load(Ordering::SeqCst) == 0 {
            self.watched_before_first_detect
                .store(true, Ordering::SeqCst);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        self.watchers.lock().unwrap().push(tx);
        Ok(Box::new(NetworkWatcher { rx }))
    }
}

fn ip(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

#[test]
fn lan_ranges_match_every_address_prefix() {
    for prefix in 0..=u16::MAX {
        let [a, b] = prefix.to_be_bytes();
        let v4 = Ipv4Addr::new(a, b, 0, 1);
        let shared = (0x6440..=0x647f).contains(&prefix);
        assert_eq!(identity::private(v4.into()), v4.is_private() || shared);
        let v6 = std::net::Ipv6Addr::new(prefix, 0, 0, 0, 0, 0, 0, 1);
        assert_eq!(identity::private(v6.into()), v6.is_unique_local());
    }
}

#[test]
fn only_an_eligible_route_breaks_a_tie() {
    let a = ip("100.64.0.1");
    let b = ip("192.168.12.1");
    let c = ip("fd00::1");
    let v4 = "0.0.0.0:4443".parse().unwrap();
    let v6 = "[::]:4443".parse().unwrap();
    for route in [
        None,
        Some(c),
        Some(ip("192.0.2.1")),
        Some(ip("10.0.0.5")),
        Some(b),
    ] {
        let network = Network::new(&[a, b, c, ip("192.0.2.1")], route);
        assert_eq!(
            lan::advertised(v4, &*network).ok().map(|s| s.ip),
            route.filter(|ip| *ip == b)
        );
        assert_eq!(lan::advertised(v6, &*network).unwrap().ip, c);
    }
    let network = Network::new(&[a, a, c], None);
    assert_eq!(lan::advertised(v4, &*network).unwrap().ip, a);
    assert_eq!(
        lan::advertised(SocketAddr::new(b, 4443), &*network).unwrap(),
        lan::Selected {
            ip: b,
            interface: None,
        }
    );
}

#[test]
fn bridge_exclusion_route_precedence_and_vpn_selection() {
    let v4: SocketAddr = "0.0.0.0:4443".parse().unwrap();
    let v6: SocketAddr = "[::]:4443".parse().unwrap();

    // 1. br0 / vmbr0 carrying the default route MUST still enroll (IPv4 & IPv6).
    for (bind, addr, iface) in [
        (v4, "10.0.0.10", "br0"),
        (v4, "192.168.1.20", "vmbr0"),
        (v6, "fd00:1::10", "br0"),
    ] {
        let net = Network::from_candidates(
            vec![
                cand(addr, iface, true),
                cand("100.64.0.9", "tailscale0", false),
                cand("fd00:2::9", "tailscale0", false),
            ],
            Some(ip(addr)),
        );
        let selected = lan::advertised(bind, &*net).unwrap();
        assert_eq!(selected.ip, ip(addr));
        assert_eq!(selected.interface.as_deref(), Some(iface));
    }

    // 2. docker0 + public default route fails loud with an actionable bridge error.
    let net = Network::from_candidates(
        vec![
            cand("203.0.113.10", "eth0", false),
            cand("172.17.0.1", "docker0", true),
        ],
        Some(ip("203.0.113.10")),
    );
    let err = lan::advertised(v4, &*net).unwrap_err().to_string();
    assert!(err.contains("only local bridge"), "{err}");
    assert!(err.contains("docker0"), "{err}");
    assert!(err.contains("explicit private IP"), "{err}");

    // 3. Multiple bridges with no or public route fail loud and list bridge names.
    let net = Network::from_candidates(
        vec![
            cand("172.17.0.1", "docker0", true),
            cand("172.18.0.1", "br-deadbeef", true),
            cand("192.168.122.1", "virbr0", true),
        ],
        None,
    );
    let err = lan::advertised(v4, &*net).unwrap_err().to_string();
    assert!(err.contains("only local bridge"), "{err}");
    assert!(err.contains("docker0"), "{err}");
    assert!(err.contains("br-deadbeef"), "{err}");
    assert!(err.contains("virbr0"), "{err}");

    // 4. Lone IPv6 ULA bridge fails loud on [::] wildcard.
    let net = Network::from_candidates(vec![cand("fd00:d0c4::1", "docker0", true)], None);
    let err = lan::advertised(v6, &*net).unwrap_err().to_string();
    assert!(err.contains("only local bridge"), "{err}");

    // 5. Explicit --cluster-listen on a bridge IP remains authoritative.
    let net = Network::from_candidates(vec![cand("172.17.0.1", "docker0", true)], None);
    assert_eq!(
        lan::advertised("172.17.0.1:4443".parse().unwrap(), &*net).unwrap(),
        lan::Selected {
            ip: ip("172.17.0.1"),
            interface: None,
        }
    );

    // 6. VPN / Tailscale interfaces stay eligible even when a local bridge exists.
    for (bind, addr, iface) in [
        (v4, "100.64.0.5", "tailscale0"),
        (v4, "10.200.0.2", "wg0"),
        (v4, "100.64.0.6", "utun3"),
        (v6, "fd7a:115c:a1e0::1", "utun3"),
    ] {
        let net = Network::from_candidates(
            vec![
                cand("172.17.0.1", "docker0", true),
                cand("fd00:b01d::1", "bridge0", true),
                cand(addr, iface, false),
            ],
            Some(ip("203.0.113.10")),
        );
        let selected = lan::advertised(bind, &*net).unwrap();
        assert_eq!(selected.ip, ip(addr));
        assert_eq!(selected.interface.as_deref(), Some(iface));
    }

    // 7. No-default-route single LAN works for both IPv4 and IPv6.
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.5", "eth1", false),
            cand("fd10::5", "eth1", false),
        ],
        None,
    );
    assert_eq!(
        lan::advertised(v4, &*net).unwrap(),
        lan::Selected {
            ip: ip("10.10.0.5"),
            interface: Some("eth1".into()),
        }
    );
    assert_eq!(
        lan::advertised(v6, &*net).unwrap(),
        lan::Selected {
            ip: ip("fd10::5"),
            interface: Some("eth1".into()),
        }
    );

    // 8. Startup stays strict when multiple non-bridge private interfaces exist.
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.5", "eth1", false),
            cand("100.64.0.5", "tailscale0", false),
        ],
        Some(ip("203.0.113.10")),
    );
    let err = lan::advertised(v4, &*net).unwrap_err().to_string();
    assert!(err.contains("multiple private LAN addresses"), "{err}");
}

#[test]
fn sticky_interface_renewal_rules() {
    let v4: SocketAddr = "0.0.0.0:4443".parse().unwrap();

    // 1. br0 enrolled via default route later loses default route (alone AND with tailscale0).
    let enrolled_br0 = Some(lan::Enrolled {
        ip: ip("10.0.0.10"),
        interface: "br0",
    });
    for extras in [vec![], vec![cand("100.64.0.5", "tailscale0", false)]] {
        let mut cands = vec![cand("10.0.0.10", "br0", true)];
        cands.extend(extras);
        let net = Network::from_candidates(cands, None);
        let selected = lan::advertised_for_renewal(v4, &*net, enrolled_br0).unwrap();
        assert_eq!(selected.ip, ip("10.0.0.10"));
        assert_eq!(selected.interface.as_deref(), Some("br0"));
    }

    // 2. eth1 enrolled -> docker0 and eth2 later appear -> keeps renewing eth1 while startup fails.
    let enrolled_eth1 = Some(lan::Enrolled {
        ip: ip("10.10.0.5"),
        interface: "eth1",
    });
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.5", "eth1", false),
            cand("172.17.0.1", "docker0", true),
            cand("192.168.50.5", "eth2", false),
        ],
        Some(ip("203.0.113.10")),
    );
    assert!(lan::advertised(v4, &*net).is_err());
    let selected = lan::advertised_for_renewal(v4, &*net, enrolled_eth1).unwrap();
    assert_eq!(selected.ip, ip("10.10.0.5"));
    assert_eq!(selected.interface.as_deref(), Some("eth1"));

    // 3. Enrolled eth1 disappears while docker0 exists -> refuses loudly, never enrolls docker0.
    let net = Network::from_candidates(
        vec![cand("172.17.0.1", "docker0", true)],
        Some(ip("203.0.113.10")),
    );
    let err = lan::advertised_for_renewal(v4, &*net, enrolled_eth1)
        .unwrap_err()
        .into_error()
        .to_string();
    assert!(err.contains("only local bridge"), "{err}");

    // 4. Enrolled IP moves to another interface amidst ambiguity -> refuses loudly.
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.5", "eth2", false),
            cand("192.168.50.5", "eth3", false),
        ],
        None,
    );
    let err = lan::advertised_for_renewal(v4, &*net, enrolled_eth1)
        .unwrap_err()
        .into_error()
        .to_string();
    assert!(err.contains("multiple private LAN addresses"), "{err}");

    // 4b. Short flap on enrolled eth1 while tailscale0 is up (no private default route)
    //     must refuse and wait rather than moving onto tailscale0 and sticking there.
    let net = Network::from_candidates(
        vec![cand("100.64.0.5", "tailscale0", false)],
        Some(ip("203.0.113.10")),
    );
    let err = lan::advertised_for_renewal(v4, &*net, enrolled_eth1)
        .unwrap_err()
        .into_error()
        .to_string();
    assert!(err.contains("eth1") && err.contains("disappeared"), "{err}");

    // 4c. Enrolled IP moves to another interface as the sole candidate (no default route)
    //     must refuse rather than silently moving to a different interface.
    let net = Network::from_candidates(vec![cand("10.10.0.5", "eth2", false)], None);
    let err = lan::advertised_for_renewal(v4, &*net, enrolled_eth1)
        .unwrap_err()
        .into_error()
        .to_string();
    assert!(err.contains("eth1") && err.contains("disappeared"), "{err}");

    // 4d. DHCP address change on the SAME enrolled interface (alone or with docker0) roams.
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.9", "eth1", false),
            cand("172.17.0.1", "docker0", true),
        ],
        Some(ip("203.0.113.10")),
    );
    let selected = lan::advertised_for_renewal(v4, &*net, enrolled_eth1).unwrap();
    assert_eq!(selected.ip, ip("10.10.0.9"));
    assert_eq!(selected.interface.as_deref(), Some("eth1"));

    // 5. Enrolled IP moves onto a bridge without a default route -> refuses loudly.
    let net = Network::from_candidates(vec![cand("10.10.0.5", "br0", true)], None);
    let err = lan::advertised_for_renewal(v4, &*net, enrolled_eth1)
        .unwrap_err()
        .into_error()
        .to_string();
    assert!(err.contains("only local bridge"), "{err}");

    // 6. Default route switching to another private interface overrides sticky and triggers roam.
    let net = Network::from_candidates(
        vec![
            cand("10.10.0.5", "eth1", false),
            cand("192.168.50.5", "eth2", false),
        ],
        Some(ip("192.168.50.5")),
    );
    let selected = lan::advertised_for_renewal(v4, &*net, enrolled_eth1).unwrap();
    assert_eq!(selected.ip, ip("192.168.50.5"));
    assert_eq!(selected.interface.as_deref(), Some("eth2"));
}

#[test]
fn linux_and_macos_bridge_classifiers() {
    // Linux sysfs classification + name fallback.
    let sysfs = tempfile::tempdir().unwrap();
    fs::create_dir_all(sysfs.path().join("br0/bridge")).unwrap();
    fs::create_dir_all(sysfs.path().join("eth0")).unwrap();
    fs::create_dir_all(sysfs.path().join("tailscale0")).unwrap();

    assert_eq!(lan::classify_linux_sysfs("br0", sysfs.path()), Some(true));
    assert_eq!(lan::classify_linux_sysfs("eth0", sysfs.path()), Some(false));
    assert_eq!(
        lan::classify_linux_sysfs("tailscale0", sysfs.path()),
        Some(false)
    );
    assert_eq!(lan::classify_linux_sysfs("docker0", sysfs.path()), None);
    assert_eq!(lan::classify_linux_sysfs("../br0", sysfs.path()), None);

    for bridge in [
        "docker0",
        "br-1234abcd",
        "br0",
        "virbr0",
        "vmbr0",
        "cni0",
        "podman0",
    ] {
        assert!(lan::is_linux_bridge_name(bridge), "{bridge}");
        assert!(lan::classify_linux_interface(
            bridge,
            None,
            None,
            sysfs.path()
        ));
    }
    for non_bridge in [
        "eth0",
        "enp3s0",
        "wlan0",
        "tailscale0",
        "wg0",
        "tun0",
        "utun3",
    ] {
        assert!(!lan::is_linux_bridge_name(non_bridge), "{non_bridge}");
        assert!(!lan::classify_linux_interface(
            non_bridge,
            None,
            None,
            sysfs.path()
        ));
    }

    // Linux netlink RTM_NEWLINK parser (bridge vs veth vs wireguard).
    fn nla(attr_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut out = Vec::with_capacity((len + 3) & !3);
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&attr_type.to_ne_bytes());
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn newlink(index: u32, name: &str, kind: Option<&str>) -> Vec<u8> {
        let mut attrs = nla(lan::watch::IFLA_IFNAME, format!("{name}\0").as_bytes());
        if let Some(kind) = kind {
            let info_kind = nla(lan::watch::IFLA_INFO_KIND, format!("{kind}\0").as_bytes());
            attrs.extend_from_slice(&nla(lan::watch::IFLA_LINKINFO | 0x8000, &info_kind));
        }
        let total = 16 + 16 + attrs.len();
        let mut msg = vec![0u8; 32];
        msg[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        msg[4..6].copy_from_slice(&lan::watch::RTM_NEWLINK.to_ne_bytes());
        msg[20..24].copy_from_slice(&index.to_ne_bytes());
        msg.extend_from_slice(&attrs);
        while !msg.len().is_multiple_of(4) {
            msg.push(0);
        }
        msg
    }

    let mut dump = Vec::new();
    dump.extend_from_slice(&newlink(2, "vmbr0", Some("bridge")));
    dump.extend_from_slice(&newlink(3, "eth0", None));
    dump.extend_from_slice(&newlink(4, "wg0", Some("wireguard")));
    let mut done = [0u8; 16];
    done[0..4].copy_from_slice(&16u32.to_ne_bytes());
    done[4..6].copy_from_slice(&lan::watch::NLMSG_DONE.to_ne_bytes());
    dump.extend_from_slice(&done);

    let mut links = lan::watch::NetlinkLinks::default();
    assert!(lan::watch::parse_netlink_links(&dump, &mut links).unwrap());
    assert!(lan::classify_linux_interface(
        "vmbr0",
        Some(2),
        Some(&links),
        sysfs.path()
    ));
    assert!(!lan::classify_linux_interface(
        "eth0",
        Some(3),
        Some(&links),
        sysfs.path()
    ));
    assert!(!lan::classify_linux_interface(
        "wg0",
        Some(4),
        Some(&links),
        sysfs.path()
    ));

    // macOS bridge classification keeps en* and utun* eligible.
    for bridge in ["bridge0", "bridge100"] {
        assert!(lan::is_macos_bridge_name(bridge), "{bridge}");
    }
    for non_bridge in ["en0", "en1", "utun0", "utun4", "lo0"] {
        assert!(!lan::is_macos_bridge_name(non_bridge), "{non_bridge}");
    }
}

#[test]
fn wire_event_parsers_and_enobufs_drain_recovery() {
    use lan::watch::{
        DrainResult, NLMSG_DONE, NLMSG_NOOP, NLMSG_OVERRUN, PF_ROUTE_VERSION, PF_RTM_ADD,
        PF_RTM_CHANGE, PF_RTM_DELADDR, PF_RTM_DELETE, PF_RTM_IFINFO, PF_RTM_IFINFO2,
        PF_RTM_NEWADDR, PF_RTM_REDIRECT, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_DELRULE,
        RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTM_NEWRULE, RecvOutcome, drain_events,
        netlink_payload_is_relevant, pf_route_payload_is_relevant,
    };

    fn nl_msg(msg_type: u16) -> [u8; 16] {
        let mut msg = [0u8; 16];
        msg[0..4].copy_from_slice(&16u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        msg
    }

    for relevant in [
        RTM_NEWLINK,
        RTM_DELLINK,
        RTM_NEWADDR,
        RTM_DELADDR,
        RTM_NEWROUTE,
        RTM_DELROUTE,
        RTM_NEWRULE,
        RTM_DELRULE,
        NLMSG_OVERRUN,
    ] {
        assert!(
            netlink_payload_is_relevant(&nl_msg(relevant)),
            "nlmsg {relevant}"
        );
    }
    assert!(!netlink_payload_is_relevant(&[]));
    assert!(!netlink_payload_is_relevant(&nl_msg(NLMSG_NOOP)));
    assert!(!netlink_payload_is_relevant(&nl_msg(NLMSG_DONE)));
    // Truncated header fails open to re-detect.
    assert!(netlink_payload_is_relevant(&[1, 2, 3]));

    fn pf_msg(version: u8, msg_type: u8, len: u16) -> Vec<u8> {
        let mut msg = vec![0u8; usize::from(len)];
        msg[0..2].copy_from_slice(&len.to_ne_bytes());
        msg[2] = version;
        msg[3] = msg_type;
        msg
    }

    for relevant in [
        PF_RTM_ADD,
        PF_RTM_DELETE,
        PF_RTM_CHANGE,
        PF_RTM_REDIRECT,
        PF_RTM_NEWADDR,
        PF_RTM_DELADDR,
        PF_RTM_IFINFO,
        PF_RTM_IFINFO2,
    ] {
        assert!(
            pf_route_payload_is_relevant(&pf_msg(PF_ROUTE_VERSION, relevant, 16)),
            "pf_route {relevant:#x}"
        );
    }
    assert!(!pf_route_payload_is_relevant(&[]));
    // RTM_GET (0x04), RTM_MISS (0x07), RTM_NEWMADDR (0x0f), RTM_DELMADDR (0x10) ignored.
    for ignored in [0x04u8, 0x07, 0x0f, 0x10] {
        assert!(
            !pf_route_payload_is_relevant(&pf_msg(PF_ROUTE_VERSION, ignored, 16)),
            "pf_route ignored {ignored:#x}"
        );
    }
    // Concatenated irrelevant + relevant message wakes.
    let mut combined = pf_msg(PF_ROUTE_VERSION, 0x04, 16);
    combined.extend_from_slice(&pf_msg(PF_ROUTE_VERSION, PF_RTM_NEWADDR, 16));
    assert!(pf_route_payload_is_relevant(&combined));
    // Truncated or unknown version fails open to re-detect.
    assert!(pf_route_payload_is_relevant(&[4, 0, PF_ROUTE_VERSION]));
    assert!(pf_route_payload_is_relevant(&pf_msg(99, 0x04, 16)));

    // Burst coalescing: 5 relevant messages drained in one pass until WouldBlock.
    let mut seq = std::collections::VecDeque::from([
        RecvOutcome::Bytes(16),
        RecvOutcome::Bytes(16),
        RecvOutcome::Interrupted,
        RecvOutcome::Bytes(16),
        RecvOutcome::WouldBlock,
    ]);
    let res = drain_events(
        |buf| {
            let next = seq.pop_front().unwrap();
            if matches!(next, RecvOutcome::Bytes(_)) {
                buf[..16].copy_from_slice(&nl_msg(RTM_NEWADDR));
            }
            next
        },
        netlink_payload_is_relevant,
    );
    assert_eq!(
        res,
        DrainResult {
            wake: true,
            clear_ready: true,
            overflow: false,
            need_reopen: false,
        }
    );

    // ENOBUFS recovery: sets overflow + wake, drains until WouldBlock, keeps socket open.
    let mut seq =
        std::collections::VecDeque::from([RecvOutcome::Overflow, RecvOutcome::WouldBlock]);
    let res = drain_events(|_| seq.pop_front().unwrap(), netlink_payload_is_relevant);
    assert_eq!(
        res,
        DrainResult {
            wake: true,
            clear_ready: true,
            overflow: true,
            need_reopen: false,
        }
    );

    // Socket error / EOF triggers reopen + immediate full re-detect.
    let res = drain_events(|_| RecvOutcome::Error, netlink_payload_is_relevant);
    assert!(res.wake && res.need_reopen);
    let res = drain_events(|_| RecvOutcome::Bytes(0), netlink_payload_is_relevant);
    assert!(res.wake && res.need_reopen);

    // Irrelevant packets only: do not wake, clear readiness.
    let mut seq =
        std::collections::VecDeque::from([RecvOutcome::Bytes(16), RecvOutcome::WouldBlock]);
    let res = drain_events(
        |buf| {
            let next = seq.pop_front().unwrap();
            if matches!(next, RecvOutcome::Bytes(_)) {
                buf[..16].copy_from_slice(&nl_msg(NLMSG_NOOP));
            }
            next
        },
        netlink_payload_is_relevant,
    );
    assert_eq!(
        res,
        DrainResult {
            wake: false,
            clear_ready: true,
            overflow: false,
            need_reopen: false,
        }
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_wire_constants_match_libc() {
    assert_eq!(lan::watch::RTM_NEWADDR, libc::RTM_NEWADDR);
    assert_eq!(lan::watch::RTM_DELADDR, libc::RTM_DELADDR);
    assert_eq!(lan::watch::RTM_NEWLINK, libc::RTM_NEWLINK);
    assert_eq!(lan::watch::RTM_DELLINK, libc::RTM_DELLINK);
    assert_eq!(lan::watch::RTM_GETLINK, libc::RTM_GETLINK);
    assert_eq!(lan::watch::RTM_NEWROUTE, libc::RTM_NEWROUTE);
    assert_eq!(lan::watch::RTM_DELROUTE, libc::RTM_DELROUTE);
    assert_eq!(lan::watch::RTM_NEWRULE, libc::RTM_NEWRULE);
    assert_eq!(lan::watch::RTM_DELRULE, libc::RTM_DELRULE);
    assert_eq!(lan::watch::NLMSG_NOOP, libc::NLMSG_NOOP as u16);
    assert_eq!(lan::watch::NLMSG_ERROR, libc::NLMSG_ERROR as u16);
    assert_eq!(lan::watch::NLMSG_DONE, libc::NLMSG_DONE as u16);
    assert_eq!(lan::watch::NLMSG_OVERRUN, libc::NLMSG_OVERRUN as u16);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_wire_constants_match_libc() {
    assert_eq!(lan::watch::PF_ROUTE_VERSION, libc::RTM_VERSION as u8);
    assert_eq!(lan::watch::PF_RTM_ADD, libc::RTM_ADD as u8);
    assert_eq!(lan::watch::PF_RTM_DELETE, libc::RTM_DELETE as u8);
    assert_eq!(lan::watch::PF_RTM_CHANGE, libc::RTM_CHANGE as u8);
    assert_eq!(lan::watch::PF_RTM_REDIRECT, libc::RTM_REDIRECT as u8);
    assert_eq!(lan::watch::PF_RTM_OLDADD, libc::RTM_OLDADD as u8);
    assert_eq!(lan::watch::PF_RTM_OLDDEL, libc::RTM_OLDDEL as u8);
    assert_eq!(lan::watch::PF_RTM_NEWADDR, libc::RTM_NEWADDR as u8);
    assert_eq!(lan::watch::PF_RTM_DELADDR, libc::RTM_DELADDR as u8);
    assert_eq!(lan::watch::PF_RTM_IFINFO, libc::RTM_IFINFO as u8);
    assert_eq!(lan::watch::PF_RTM_IFINFO2, libc::RTM_IFINFO2 as u8);
}

async fn startup_error(panel: &Panel, reason: &str) {
    let (mut task, mut live) = panel.launch(&[]);
    let error = timeout(WAIT, async {
        tokio::select! {
            biased;
            result = &mut task => result.unwrap().unwrap_err(),
            Some(_) = live.recv() => panic!("node unexpectedly served"),
        }
    })
    .await
    .unwrap();
    assert!(format!("{error:#}").contains(reason), "{error:#}");
}

#[tokio::test]
async fn unusable_addresses_never_reach_enrollment() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut panel = Panel::new(Mesh::new(), "node", false).await;
            for host in [
                "127.0.0.1",
                "0.0.0.0",
                "224.0.0.1",
                "169.254.1.1",
                "100.128.0.1",
                "8.8.8.8",
                "::1",
                "::",
                "::ffff:10.0.0.1",
                "ff02::1",
                "fe80::1",
                "2001:db8::1",
            ] {
                let host = ip(host);
                panel.bind = if host.is_ipv4() {
                    "0.0.0.0:4443"
                } else {
                    "[::]:4443"
                }
                .parse()
                .unwrap();
                panel.detector = Network::new(&[host], Some(host));
                startup_error(&panel, "no private LAN").await;
            }
            panel.bind = "0.0.0.0:4443".parse().unwrap();
            panel.detector = Network::new(&[], None);
            startup_error(&panel, "no private LAN").await;
            // Lone container bridge with public default route refuses startup.
            panel.detector = Network::from_candidates(
                vec![
                    cand("203.0.113.10", "eth0", false),
                    cand("172.17.0.1", "docker0", true),
                ],
                Some(ip("203.0.113.10")),
            );
            startup_error(&panel, "only local bridge").await;
            // Multiple container bridges refuse startup.
            panel.detector = Network::from_candidates(
                vec![
                    cand("172.17.0.1", "docker0", true),
                    cand("172.18.0.1", "br-cafe", true),
                ],
                None,
            );
            startup_error(&panel, "only local bridge").await;
            // Ambiguous non-bridge private interfaces refuse startup.
            panel.detector = Network::new(&[ip("10.0.0.2"), ip("10.0.0.3")], None);
            startup_error(&panel, "explicit private IP").await;
            panel.bind.set_port(0);
            panel.detector = Network::new(&[panel.addr.ip()], None);
            startup_error(&panel, "nonzero").await;
            assert!(panel.attempts.try_recv().is_err());
        })
        .await;
}

fn other_address(first: IpAddr) -> IpAddr {
    [ip("10.42.0.1"), ip("10.42.0.2")]
        .into_iter()
        .find(|ip| *ip != first)
        .unwrap()
}

#[tokio::test]
async fn offline_wildcard_requires_the_detected_san_and_committed_pair() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut panel = Panel::new(Mesh::direct(), "server", false).await;
            let first = panel.addr.ip();
            let other = other_address(first);
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = Network::new(&[first], None);
            panel.start(&[]).await.stop().await;
            let old = fs::read(panel.path("identity.json")).unwrap();
            panel.server.abort();
            let _ = (&mut panel.server).await;
            panel.detector = Network::new(&[other], None);
            startup_error(&panel, "unexpected mesh certificate SAN").await;

            // A crash between staging a replacement and committing its PEM
            // must still boot the last complete generation and clean up the
            // unreferenced staged file on publish.
            let name = {
                let state =
                    State::open(panel.path(""), panel.bind, panel.detector.clone()).unwrap();
                let mut uncommitted = state.cached().unwrap();
                uncommitted.cert_pem.push('\n');
                state.stage(&uncommitted).unwrap()
            };
            panel.detector = Network::new(&[first], None);
            panel.start(&[]).await.stop().await;
            assert_eq!(fs::read(panel.path("identity.json")).unwrap(), old);
            assert!(!panel.path(&name).exists());
            // Even a valid, differently encoded PEM cannot silently replace
            // the bytes that the TLS listener would load.
            let mut mismatched: Identity = serde_json::from_slice(&old).unwrap();
            mismatched.cert_pem.push('\n');
            fs::write(
                panel.path("identity.json"),
                serde_json::to_vec(&mismatched).unwrap(),
            )
            .unwrap();
            startup_error(&panel, "cached mesh identity mismatch").await;
            // Pre-v0.1.0 unversioned identity.json is no longer migrated.
            fs::write(panel.path("identity.json"), &old).unwrap();
            fs::rename(
                panel.path("identity.json"),
                panel.path("").join("identity.json"),
            )
            .unwrap();
            startup_error(&panel, "no cached mesh identity").await;
        })
        .await;
}

#[tokio::test]
async fn revoked_issuer_during_lan_loss_keeps_watching_across_both_rebuilds() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut panel = Panel::new(old.clone(), "roaming", false).await;
            let first = panel.addr.ip();
            let second = other_address(first);
            let network = Network::new(&[first], None);
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = network.clone();
            let mut node = panel.start(&[]).await;
            let original = panel.certificate().await;
            panel.attempted().await;

            // With the LAN down, revoking the only issuer forces replacement,
            // which waits for a trusted CA.
            network.change(&[]).await;
            let mut shutdown = node.live.shutdown.clone();
            panel.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            panel.apply(&mut node).await;
            timeout(WAIT, shutdown.started()).await.unwrap();
            assert!(node.live.roots.borrow().is_empty());

            // Restoring trust makes replacement re-detect, then wait for the
            // original interface to return. The old CA is still listed and
            // still answering CSRs, but is no longer trusted.
            let mut seen = network.seen.subscribe();
            let mut shutdown = node.live.shutdown.clone();
            panel.snapshot["mesh_ca"] = json!(format!("{}{}", old.root, new.root));
            panel.apply(&mut node).await;
            timeout(WAIT, shutdown.started()).await.unwrap();
            assert_eq!(
                fingerprint(&node.live.roots.borrow()),
                fingerprint(&new.root)
            );
            timeout(WAIT, seen.changed()).await.unwrap().unwrap();
            assert!(panel.attempts.try_recv().is_err());
            panel.expected_ip.send_replace(second);
            network.change(&[second]).await;
            panel.certificate().await;
            panel.certificate().await; // Retrying proves the first response was rejected.
            assert_eq!(
                fingerprint(&fs::read_to_string(panel.path("leaf.pem")).unwrap()),
                original["hash"]
            );
            panel.authority.send_replace(new);
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;

            // The same subscription continues watching after replacement.
            panel.expected_ip.send_replace(first);
            network.change(&[first]).await;
            let returned = panel.certificate().await;
            panel.installed(&returned).await;
            node.stop().await;
        })
        .await;
}

#[tokio::test]
async fn offline_wildcard_skips_unavailable_dial_and_renews_on_the_enrolled_interface() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut panel = Panel::new(Mesh::direct(), "offline", false).await;
            let first = panel.addr.ip();
            let network = Network::new(&[first], None);
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = network.clone();
            let path = panel.dir.path().join("node.toml");
            let config = fs::read_to_string(&path).unwrap();
            fs::write(path, format!("{config}\n[connect.websocket]\nenabled = false\n")).unwrap();
            let node = panel.start(&[]).await;
            let original = panel.certificate().await;
            panel.attempted().await;

            // A verified but locally undialable update is saved before the
            // online node stops. It must still allow cached startup.
            let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let mut update = panel.snapshot.clone();
            update["upstreams"] = json!([{
                "url":"wss://localhost/project", "root":"project", "token": token(&signing, "offline")
            }]);
            panel.events.send(update).unwrap();
            let error = timeout(WAIT, node.task).await.unwrap().unwrap().unwrap_err();
            assert!(matches!(
                error.downcast_ref::<moq_tokio::Error>(),
                Some(moq_tokio::Error::Undialable { .. })
            ));
            let cached: Value = serde_json::from_slice(&fs::read(panel.path("snapshot.json")).unwrap()).unwrap();
            assert_eq!(cached["upstreams"].as_array().unwrap().len(), 1);

            panel.status.set([503, 200]);
            let offline = panel.start(&[]).await;
            let failed = panel.attempted().await;
            panel.installed(&original).await;
            // Startup was unambiguous. A second NIC appears during backoff.
            network.change(&[first, other_address(first)]).await;
            let retried = panel.attempted().await;
            assert!(retried - failed >= api::backoff(None));
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            assert_ne!(renewed["hash"], original["hash"]);
            offline.stop().await;
        })
        .await;
}

#[tokio::test]
async fn real_node_sticky_renewal_and_event_driven_replacement_recovery() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // 1. Default-route bridge br0 enrolls, loses its default route while
            //    tailscale0 is present, and still renews on br0 when the mesh CA rotates.
            let mut panel = Panel::new(Mesh::direct(), "bridge-sticky", false).await;
            let first = panel.addr.ip();
            let network = Network::from_candidates(
                vec![
                    bridge_cand(first, "br0"),
                    lan_cand(ip("100.64.0.7"), "tailscale0"),
                ],
                Some(first),
            );
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = network.clone();
            let mut node = panel.start(&[]).await;
            assert!(
                network.watched_before_first_detect.load(Ordering::SeqCst),
                "watcher must be subscribed before the initial detect()"
            );
            let initial = panel.certificate().await;
            panel.attempted().await;

            // br0 loses its default route while tailscale0 stays up.
            network
                .update(
                    vec![
                        bridge_cand(first, "br0"),
                        lan_cand(ip("100.64.0.7"), "tailscale0"),
                    ],
                    None,
                )
                .await;
            assert!(panel.attempts.try_recv().is_err());

            // Force renewal by rotating the mesh CA: must still renew br0 (not tailscale0).
            let rotated = Mesh::direct();
            panel.authority.send_replace(rotated.clone());
            panel.snapshot["mesh_ca"] = json!(rotated.root);
            panel.apply(&mut node).await;
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            panel.attempted().await;
            assert_ne!(renewed["hash"], initial["hash"]);
            node.stop().await;

            // 2. eth1 enrolled -> docker0 + eth2 appear -> still renews eth1.
            //    Then eth1 disappears while docker0 remains -> renewal blocks inside
            //    replacement() (never enrolling docker0) until an event delivers `second`,
            //    then route change and ENOBUFS-style full re-detect immediately roam.
            let mut panel = Panel::new(Mesh::direct(), "eth1-sticky", false).await;
            let first = panel.addr.ip();
            let second = other_address(first);
            let third = [ip("10.42.0.1"), ip("10.42.0.2"), ip("10.42.0.3")]
                .into_iter()
                .find(|candidate| *candidate != first && *candidate != second)
                .unwrap();
            let network =
                Network::from_candidates(vec![lan_cand(first, "eth1")], Some(ip("203.0.113.10")));
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = network.clone();
            let mut node = panel.start(&[]).await;
            let initial = panel.certificate().await;
            panel.attempted().await;

            // docker0 and another private NIC eth2 appear after enrollment.
            network
                .update(
                    vec![
                        lan_cand(first, "eth1"),
                        bridge_cand(ip("172.17.0.1"), "docker0"),
                        lan_cand(second, "eth2"),
                    ],
                    Some(ip("203.0.113.10")),
                )
                .await;
            assert!(panel.attempts.try_recv().is_err());

            // Force renewal via CA rotation -> must renew `first` on `eth1`.
            let ca2 = Mesh::direct();
            panel.authority.send_replace(ca2.clone());
            panel.snapshot["mesh_ca"] = json!(ca2.root);
            panel.apply(&mut node).await;
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            panel.attempted().await;
            assert_ne!(renewed["hash"], initial["hash"]);

            // Now eth1 disappears while docker0 and tailscale0 remain, and CA rotates
            // to enter replacement(). Neither docker0 nor tailscale0 may be hijacked.
            network
                .update(
                    vec![
                        bridge_cand(ip("172.17.0.1"), "docker0"),
                        lan_cand(ip("100.64.0.7"), "tailscale0"),
                    ],
                    Some(ip("203.0.113.10")),
                )
                .await;
            let before_replacement = *network.seen.borrow();
            let ca3 = Mesh::direct();
            panel.authority.send_replace(ca3.clone());
            panel.snapshot["mesh_ca"] = json!(ca3.root);
            panel.apply(&mut node).await;
            // Wait for replacement() to run detect() and block on watcher.changed().
            let mut seen = network.seen.subscribe();
            timeout(WAIT, seen.wait_for(|count| *count > before_replacement))
                .await
                .unwrap()
                .unwrap();
            // Must NOT enroll docker0 or hijack tailscale0 during eth1's outage.
            assert!(panel.attempts.try_recv().is_err());

            // Deliver an event with a new DHCP address on eth1 (while docker0 stays up)
            // -> replacement() wakes immediately and enrolls `second` on `eth1`.
            panel.expected_ip.send_replace(second);
            network
                .update(
                    vec![
                        bridge_cand(ip("172.17.0.1"), "docker0"),
                        lan_cand(second, "eth1"),
                    ],
                    Some(ip("203.0.113.10")),
                )
                .await;
            let recovered = panel.certificate().await;
            panel.installed(&recovered).await;
            panel.attempted().await;

            // Route change selects `third` on `eth3` immediately.
            panel.expected_ip.send_replace(third);
            network
                .update(
                    vec![lan_cand(second, "eth1"), lan_cand(third, "eth3")],
                    Some(third),
                )
                .await;
            let routed = panel.certificate().await;
            panel.installed(&routed).await;
            panel.attempted().await;

            // ENOBUFS-style recovery: state changed while events were dropped,
            // then a single overflow/re-detect notification triggers full re-detect.
            panel.expected_ip.send_replace(first);
            network.set_silent(vec![lan_cand(first, "eth3")], None);
            network.trigger_redetect().await;
            let overflow_roamed = panel.certificate().await;
            panel.installed(&overflow_roamed).await;
            panel.attempted().await;

            node.stop().await;
        })
        .await;
}

#[tokio::test]
async fn wildcard_roams_without_restarting_peers_or_local_proxies() {
    tokio::task::LocalSet::new().run_until(roam()).await;
}

async fn roam() {
    let mesh = Mesh::direct();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(mesh, "client", false).await;
    let first = server.addr.ip();
    let second = lan::interfaces()
        .unwrap()
        .into_iter()
        .find(|candidate| {
            candidate.ip.is_ipv4()
                && candidate.ip != first
                && identity::private(candidate.ip)
                && !candidate.local_bridge
        })
        .map(|candidate| candidate.ip);
    let next = second.unwrap_or_else(|| other_address(first));
    let network = Network::new(&[first], None);
    server.bind.set_ip(ip("0.0.0.0"));
    server.detector = network.clone();
    let mut dialing = client.start(&["--dial", "127.0.0.1:0=tcp"]).await;
    let client_cert = client.certificate().await;
    let unused = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
    let mut inbound = client.peer(&client_cert);
    inbound["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
    server.snapshot["peers"] = json!([inbound]);
    server.snapshot["revoked_certs"] = json!(["aa".repeat(32)]);
    let mut serving = server
        .start(&[
            "--expose",
            &format!("tcp={}", echo_server().await),
            "--dial",
            "127.0.0.1:0=tcp",
        ])
        .await;
    let original = server.certificate().await;
    server.attempted().await;
    let policy = fs::read(server.path("snapshot.json")).unwrap();
    let identity = fs::read(server.path("identity.json")).unwrap();
    let public = serving.live.public;
    let proxies = serving.live.bound.clone();
    client.snapshot["peers"] = json!([server.peer(&original)]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    let bind = dialing.live.bound[0];
    let mut tcp = traffic(&dialing, bind).await;

    for ips in [vec![], vec![first, next], vec![ip("169.254.1.1")]] {
        network.change(&ips).await;
        echo(&mut tcp).await;
        assert!(server.attempts.try_recv().is_err());
    }
    server.status.set([503]);
    server.expected_ip.send_replace(next);
    network.change(&[next]).await;
    let failure = server.attempted().await;
    let retry = server.attempted().await;
    assert!(retry - failure >= api::backoff(None));
    echo(&mut tcp).await;
    assert_eq!(fs::read(server.path("snapshot.json")).unwrap(), policy);
    assert_eq!(fs::read(server.path("identity.json")).unwrap(), identity);
    server.status.set([200]);
    let mut fresh = server.certificate().await;
    server.installed(&fresh).await;
    // On a single-address host, simulate a round trip and only dial the
    // address actually assigned here. Never send a packet to a synthetic IP.
    if second.is_none() {
        server.expected_ip.send_replace(first);
        network.change(&[first]).await;
        fresh = server.certificate().await;
        server.installed(&fresh).await;
    } else {
        server.addr.set_ip(next);
    }
    assert_ne!(fresh["hash"], original["hash"]);
    server.apply(&mut serving).await;
    assert_eq!(serving.live.public, public);
    assert_eq!(serving.live.bound, proxies);
    client.snapshot["peers"] = json!([]);
    client.apply(&mut dialing).await;
    dialing.links(0).await;
    client.snapshot["peers"] = json!([server.peer(&fresh)]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    drop(traffic(&dialing, bind).await);
    dialing.stop().await;
    serving.stop().await;
}

/// Exercise real Linux `NETLINK_ROUTE` notifications, kernel bridge detection,
/// route precedence, and sticky renewal inside an isolated `unshare -Urn`
/// network namespace without touching the host's network configuration.
#[cfg(target_os = "linux")]
#[test]
fn linux_netns_bridge_exclusion_and_live_netlink_events() {
    use std::process::Command;

    let probe = Command::new("unshare")
        .args(["-Urn", "ip", "link", "show", "lo"])
        .output();
    match probe {
        Ok(out) if out.status.success() => {}
        _ => {
            // Pure Nix build sandboxes or locked-down containers may not expose
            // unprivileged user namespaces or `ip`.
            eprintln!("skipping linux netns test: unshare -Urn / ip unavailable in this sandbox");
            return;
        }
    }

    let exe = std::env::current_exe().unwrap();
    let output = Command::new("unshare")
        .arg("-Urn")
        .arg(exe)
        .args([
            "--exact",
            "control::test::roam::netns_child_exercise",
            "--ignored",
            "--nocapture",
        ])
        .output()
        .expect("spawn unshare -Urn child");
    assert!(
        output.status.success(),
        "netns child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "invoked inside an isolated unshare -Urn namespace by linux_netns_bridge_exclusion_and_live_netlink_events"]
async fn netns_child_exercise() {
    use std::process::Command;

    fn ip_cmd(args: &[&str]) {
        let status = Command::new("ip")
            .args(args)
            .status()
            .expect("run ip in isolated netns");
        assert!(status.success(), "ip {:?} failed", args);
    }

    let v4: SocketAddr = "0.0.0.0:4443".parse().unwrap();

    // 1. Real kernel bridge alone -> classified as local_bridge, fails loud.
    ip_cmd(&["link", "add", "br0", "type", "bridge"]);
    ip_cmd(&["link", "set", "br0", "up"]);
    ip_cmd(&["addr", "add", "172.17.0.1/16", "dev", "br0"]);
    let ifaces = lan::interfaces().unwrap();
    assert!(
        ifaces
            .iter()
            .any(|c| c.interface == "br0" && c.ip == ip("172.17.0.1") && c.local_bridge),
        "expected br0 bridge candidate in {ifaces:?}"
    );
    let err = lan::advertised(v4, &lan::System).unwrap_err().to_string();
    assert!(err.contains("only local bridge"), "{err}");
    assert!(err.contains("br0"), "{err}");

    // 2. Default route over br0 -> MUST enroll br0.
    ip_cmd(&["route", "add", "default", "dev", "br0"]);
    let selected = lan::advertised(v4, &lan::System).unwrap();
    assert_eq!(selected.ip, ip("172.17.0.1"));
    assert_eq!(selected.interface.as_deref(), Some("br0"));

    // 3. Open live NETLINK_ROUTE watcher, delete default route, add real non-bridge lan0.
    let mut watcher = lan::Detector::watch(&lan::System).unwrap();
    ip_cmd(&["route", "del", "default", "dev", "br0"]);
    timeout(Duration::from_secs(2), watcher.changed())
        .await
        .expect("netlink watcher should wake on route delete");

    // Sticky renewal on br0 still succeeds after route loss.
    let sticky_br0 = lan::advertised_for_renewal(
        v4,
        &lan::System,
        Some(lan::Enrolled {
            ip: ip("172.17.0.1"),
            interface: "br0",
        }),
    )
    .unwrap();
    assert_eq!(sticky_br0.ip, ip("172.17.0.1"));
    assert_eq!(sticky_br0.interface.as_deref(), Some("br0"));

    // Add non-bridge lan0; br0 is excluded in fallback so startup picks lan0.
    ip_cmd(&["link", "add", "lan0", "type", "dummy"]);
    ip_cmd(&["link", "set", "lan0", "up"]);
    ip_cmd(&["addr", "add", "10.77.0.1/24", "dev", "lan0"]);
    timeout(Duration::from_secs(2), watcher.changed())
        .await
        .expect("netlink watcher should wake on address add");
    let selected = lan::advertised(v4, &lan::System).unwrap();
    assert_eq!(selected.ip, ip("10.77.0.1"));
    assert_eq!(selected.interface.as_deref(), Some("lan0"));

    // 4. Address roam on lan0 triggers immediate NETLINK_ROUTE wakeup.
    ip_cmd(&["addr", "add", "10.77.0.2/24", "dev", "lan0"]);
    ip_cmd(&["addr", "del", "10.77.0.1/24", "dev", "lan0"]);
    timeout(Duration::from_secs(2), watcher.changed())
        .await
        .expect("netlink watcher should wake on address roam");
    let roamed = lan::advertised(v4, &lan::System).unwrap();
    assert_eq!(roamed.ip, ip("10.77.0.2"));
    assert_eq!(roamed.interface.as_deref(), Some("lan0"));

    // 5. Add second non-bridge lan1 -> startup is ambiguous, sticky lan0 keeps renewing.
    ip_cmd(&["link", "add", "lan1", "type", "dummy"]);
    ip_cmd(&["link", "set", "lan1", "up"]);
    ip_cmd(&["addr", "add", "10.77.1.1/24", "dev", "lan1"]);
    timeout(Duration::from_secs(2), watcher.changed())
        .await
        .expect("netlink watcher should wake on second interface");
    let err = lan::advertised(v4, &lan::System).unwrap_err().to_string();
    assert!(err.contains("multiple private LAN addresses"), "{err}");
    let sticky_lan0 = lan::advertised_for_renewal(
        v4,
        &lan::System,
        Some(lan::Enrolled {
            ip: ip("10.77.0.2"),
            interface: "lan0",
        }),
    )
    .unwrap();
    assert_eq!(sticky_lan0.ip, ip("10.77.0.2"));
    assert_eq!(sticky_lan0.interface.as_deref(), Some("lan0"));

    // 6. Default route change to lan1 wakes watcher and overrides sticky lan0.
    ip_cmd(&["route", "add", "default", "dev", "lan1"]);
    timeout(Duration::from_secs(2), watcher.changed())
        .await
        .expect("netlink watcher should wake on default route add");
    let routed = lan::advertised_for_renewal(
        v4,
        &lan::System,
        Some(lan::Enrolled {
            ip: ip("10.77.0.2"),
            interface: "lan0",
        }),
    )
    .unwrap();
    assert_eq!(routed.ip, ip("10.77.1.1"));
    assert_eq!(routed.interface.as_deref(), Some("lan1"));

    // 7. IPv6 Docker-style `fd00::1/64` on a local bridge without a default route
    //    must NOT fool the IPv6 route probe into enrolling `br0`.
    let v6: SocketAddr = "[::]:4443".parse().unwrap();
    ip_cmd(&["-6", "addr", "add", "fd00::1/64", "dev", "br0", "nodad"]);
    let err = lan::advertised(v6, &lan::System).unwrap_err().to_string();
    assert!(err.contains("only local bridge"), "{err}");
    assert!(err.contains("br0"), "{err}");
    // Once `br0` carries the IPv6 default route, it IS enrolled.
    ip_cmd(&["-6", "route", "add", "default", "dev", "br0"]);
    let v6_selected = lan::advertised(v6, &lan::System).unwrap();
    assert_eq!(v6_selected.ip, ip("fd00::1"));
    assert_eq!(v6_selected.interface.as_deref(), Some("br0"));
}

#[tokio::test]
async fn transient_detect_errors_retry_with_backoff_without_network_events() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut panel = Panel::new(Mesh::direct(), "transient-detect", false).await;
            let first = panel.addr.ip();
            let second = other_address(first);
            let network = Network::from_candidates(vec![lan_cand(first, "eth1")], None);
            panel.bind.set_ip(ip("0.0.0.0"));
            panel.detector = network.clone();
            let mut node = panel.start(&[]).await;
            let _initial = panel.certificate().await;
            panel.attempted().await;

            // 1. Transient getifaddrs failure during a roam event in renew() must
            //    retry with backoff and enroll `second` with ZERO extra events.
            panel.expected_ip.send_replace(second);
            network.fail_detects.store(1, Ordering::SeqCst);
            network.update(vec![lan_cand(second, "eth1")], None).await;
            let roamed = panel.certificate().await;
            panel.installed(&roamed).await;
            panel.attempted().await;

            // 2. Transient getifaddrs failure inside replacement() (triggered by
            //    CA rotation, with ZERO network events) must retry with backoff
            //    rather than blocking indefinitely on watcher.changed().
            network.fail_detects.store(1, Ordering::SeqCst);
            let ca2 = Mesh::direct();
            panel.authority.send_replace(ca2.clone());
            panel.snapshot["mesh_ca"] = json!(ca2.root);
            panel.apply(&mut node).await;
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            panel.attempted().await;

            node.stop().await;
        })
        .await;
}

/// Read-only live verification of the macOS `PF_ROUTE` watcher socket and
/// interface bridge/utun classification without modifying host networking.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_live_pf_route_watcher_and_interface_classification() {
    let mut watcher = lan::Detector::watch(&lan::System).unwrap();
    // Non-blocking PF_ROUTE socket should register cleanly with AsyncFd and
    // stay pending when no routing changes arrive.
    let idle = timeout(Duration::from_millis(50), watcher.changed()).await;
    // Either stays pending (typical idle host) or returns cleanly on a live event.
    let _ = idle;

    let ifaces = lan::interfaces().unwrap();
    for candidate in &ifaces {
        assert_eq!(
            candidate.local_bridge,
            lan::is_macos_bridge_name(&candidate.interface),
            "{candidate:?}"
        );
    }
}
