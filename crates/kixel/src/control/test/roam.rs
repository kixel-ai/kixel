use super::*;

struct Network {
    addresses: watch::Sender<Vec<IpAddr>>,
    route: Option<IpAddr>,
    seen: watch::Sender<Vec<IpAddr>>,
}

impl Network {
    fn new(ips: &[IpAddr], route: Option<IpAddr>) -> Arc<Self> {
        Arc::new(Self {
            addresses: watch::channel(ips.to_vec()).0,
            route,
            seen: watch::channel(vec![]).0,
        })
    }

    async fn change(&self, ips: &[IpAddr]) {
        let mut seen = self.seen.subscribe();
        self.addresses.send_replace(ips.to_vec());
        timeout(WAIT, seen.wait_for(|current| current == ips))
            .await
            .unwrap()
            .unwrap();
    }
}

impl lan::Detector for Network {
    fn detect(&self, _: IpAddr) -> Result<lan::Candidates> {
        let addresses = self.addresses.borrow().clone();
        self.seen.send_replace(addresses.clone());
        Ok(lan::Candidates {
            addresses,
            route: self.route,
        })
    }

    fn interval(&self) -> Duration {
        api::backoff(None)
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
            lan::advertised(v4, &*network).ok(),
            route.filter(|ip| *ip == b)
        );
        assert_eq!(lan::advertised(v6, &*network).unwrap(), c);
    }
    let network = Network::new(&[a, a, c], None);
    assert_eq!(lan::advertised(v4, &*network).unwrap(), a);
    assert_eq!(
        lan::advertised(SocketAddr::new(b, 4443), &*network).unwrap(),
        b
    );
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
        .find(|ip| ip.is_ipv4() && *ip != first && identity::private(*ip));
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
