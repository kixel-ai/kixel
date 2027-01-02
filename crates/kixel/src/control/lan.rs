//! Keep the listener wildcard while advertising exactly one private address.
pub(super) mod watch;

#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    task::{Context, Poll},
};

use anyhow::{Context as _, Result, anyhow};

use super::identity::private;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Candidate {
    pub ip: IpAddr,
    pub interface: String,
    pub local_bridge: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Selected {
    pub ip: IpAddr,
    pub interface: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Enrolled<'a> {
    pub ip: IpAddr,
    pub interface: &'a str,
}

#[derive(Debug)]
pub(super) enum SelectError {
    /// Transient OS or interface-enumeration failure (e.g. `EMFILE`, `ENOMEM`):
    /// retry with backoff rather than waiting indefinitely for a network event.
    Detect(anyhow::Error),
    /// Deterministic selection refusal (invalid config, no private IP,
    /// bridge-only fallback, or ambiguous private interfaces).
    Refused(anyhow::Error),
}

impl SelectError {
    pub(super) fn into_error(self) -> anyhow::Error {
        match self {
            Self::Detect(err) | Self::Refused(err) => err,
        }
    }
}

pub(super) struct Candidates {
    pub addresses: Vec<Candidate>,
    pub route: Option<IpAddr>,
}

pub(super) trait Watcher: Send {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

impl dyn Watcher + '_ {
    pub(super) async fn changed(&mut self) {
        std::future::poll_fn(|cx| self.poll_changed(cx)).await
    }
}

pub(super) trait Detector: Send + Sync {
    fn detect(&self, family: IpAddr) -> Result<Candidates>;

    /// Subscribe to OS address, link, and route notifications. Must be called
    /// before the initial `detect()` so no change between startup and watch is
    /// missed.
    fn watch(&self) -> Result<Box<dyn Watcher>>;
}

pub(super) struct System;

/// Classify a Linux interface via `/sys/class/net/<name>/bridge`.
/// Returns `None` when sysfs does not expose `<name>`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn classify_linux_sysfs(name: &str, sysfs_net: &Path) -> Option<bool> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return None;
    }
    let dev = sysfs_net.join(name);
    if !dev.exists() {
        return None;
    }
    Some(dev.join("bridge").exists())
}

/// Name-based fallback for Linux local container/virtual bridges when neither
/// netlink link metadata nor sysfs is available. Keeps VPN/mesh interfaces
/// (`tailscale*`, `wg*`, `tun*`, `utun*`) eligible.
#[cfg(any(target_os = "linux", test))]
pub(super) fn is_linux_bridge_name(name: &str) -> bool {
    ["docker", "br-", "virbr", "vmbr", "cni", "podman"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        // `br0`, but not a name that merely starts with "br".
        || name
            .strip_prefix("br")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn classify_linux_interface(
    name: &str,
    index: Option<u32>,
    netlink: Option<&watch::NetlinkLinks>,
    sysfs_net: &Path,
) -> bool {
    if let Some(links) = netlink {
        if let Some(is_bridge) = index.and_then(|idx| links.by_index.get(&idx).copied()) {
            return is_bridge;
        }
        if let Some(is_bridge) = links.by_name.get(name).copied() {
            return is_bridge;
        }
    }
    if let Some(is_bridge) = classify_linux_sysfs(name, sysfs_net) {
        return is_bridge;
    }
    is_linux_bridge_name(name)
}

/// Classify local software bridges on macOS (`bridge*`), keeping physical LAN
/// and `utun*` VPN/Tailscale interfaces eligible.
#[cfg(any(target_os = "macos", test))]
pub(super) fn is_macos_bridge_name(name: &str) -> bool {
    name.starts_with("bridge")
}

pub(super) fn interfaces() -> Result<Vec<Candidate>> {
    #[cfg(target_os = "linux")]
    let netlink = watch::netlink_links().ok();
    #[cfg(target_os = "linux")]
    let sysfs_net = Path::new("/sys/class/net");

    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .filter(if_addrs::Interface::is_oper_up)
        .map(|interface| {
            #[cfg(target_os = "linux")]
            let local_bridge = classify_linux_interface(
                &interface.name,
                interface.index,
                netlink.as_ref(),
                sysfs_net,
            );
            #[cfg(target_os = "macos")]
            let local_bridge = is_macos_bridge_name(&interface.name);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let local_bridge = false;

            Candidate {
                ip: interface.ip(),
                interface: interface.name,
                local_bridge,
            }
        })
        .collect())
}

fn is_transient_probe_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

impl Detector for System {
    fn detect(&self, family: IpAddr) -> Result<Candidates> {
        const IPV4_ROUTE_PROBE: &str = "192.0.2.1:9";
        // Use a high-end ULA that will not sit on-link in common container
        // prefixes such as Docker's `fd00::/80` or `fd00::/64`.
        const IPV6_ROUTE_PROBE: &str = "[fdff:ffff:ffff:ffff::1]:9";

        let addresses = interfaces()?;
        // UDP connect asks the kernel for a source address without sending
        // anything. A LAN with no route off-link can still have one candidate.
        let probe: SocketAddr = if family.is_ipv4() {
            IPV4_ROUTE_PROBE.parse().expect("valid IPv4 probe")
        } else {
            IPV6_ROUTE_PROBE.parse().expect("valid IPv6 probe")
        };
        let route = match UdpSocket::bind((family, 0)).and_then(|socket| {
            socket.connect(probe)?;
            Ok(socket.local_addr()?.ip())
        }) {
            Ok(ip) if ip != probe.ip() => Some(ip),
            Ok(_) => None,
            Err(err) if is_transient_probe_error(&err) => {
                return Err(err).context("probe default route for --cluster-listen");
            }
            Err(_) => None,
        };
        Ok(Candidates { addresses, route })
    }

    fn watch(&self) -> Result<Box<dyn Watcher>> {
        watch::system_watcher()
    }
}

fn pick_route_match<'a>(
    addresses: &'a [Candidate],
    route_ip: IpAddr,
    enrolled: Option<Enrolled<'_>>,
) -> Option<&'a Candidate> {
    if let Some(enrolled) = enrolled
        && enrolled.ip == route_ip
        && let Some(matched) = addresses
            .iter()
            .find(|candidate| candidate.ip == route_ip && candidate.interface == enrolled.interface)
    {
        return Some(matched);
    }
    addresses
        .iter()
        .find(|candidate| candidate.ip == route_ip && !candidate.local_bridge)
        .or_else(|| addresses.iter().find(|candidate| candidate.ip == route_ip))
}

pub(super) fn advertised(bind: SocketAddr, detector: &dyn Detector) -> Result<Selected> {
    select(bind, detector, None).map_err(SelectError::into_error)
}

pub(super) fn advertised_for_renewal(
    bind: SocketAddr,
    detector: &dyn Detector,
    enrolled: Option<Enrolled<'_>>,
) -> std::result::Result<Selected, SelectError> {
    select(bind, detector, enrolled)
}

fn select(
    bind: SocketAddr,
    detector: &dyn Detector,
    enrolled: Option<Enrolled<'_>>,
) -> std::result::Result<Selected, SelectError> {
    if bind.port() == 0 {
        return Err(SelectError::Refused(anyhow!(
            "--control requires a nonzero --cluster-listen port"
        )));
    }
    let family = bind.ip();
    if !family.is_unspecified() {
        if !private(family) {
            return Err(SelectError::Refused(anyhow!(
                "--control requires a private --cluster-listen IP"
            )));
        }
        return Ok(Selected {
            ip: family,
            interface: None,
        });
    }
    let Candidates {
        mut addresses,
        route,
    } = detector.detect(family).map_err(SelectError::Detect)?;
    addresses
        .retain(|candidate| candidate.ip.is_ipv4() == family.is_ipv4() && private(candidate.ip));

    // 1. Default-route-selected private IP always wins if eligible, even on a bridge.
    if let Some(route_ip) = route
        && let Some(matched) = pick_route_match(&addresses, route_ip, enrolled)
    {
        return Ok(Selected {
            ip: matched.ip,
            interface: Some(matched.interface.clone()),
        });
    }

    // 2. Running renewal keeps an already-enrolled (ip, interface) that is still
    //    present and up BEFORE applying the fallback bridge filter.
    if let Some(enrolled) = enrolled
        && let Some(matched) = addresses.iter().find(|candidate| {
            candidate.ip == enrolled.ip && candidate.interface == enrolled.interface
        })
    {
        return Ok(Selected {
            ip: matched.ip,
            interface: Some(matched.interface.clone()),
        });
    }

    if addresses.is_empty() {
        return Err(SelectError::Refused(anyhow!(
            "no private LAN address for --cluster-listen"
        )));
    }

    // 3. No-route / public-default-route fallback excludes local bridges.
    let mut non_bridge = Vec::new();
    let mut bridges = Vec::new();
    for candidate in addresses {
        if candidate.local_bridge {
            if !bridges.iter().any(|name| name == &candidate.interface) {
                bridges.push(candidate.interface);
            }
        } else {
            non_bridge.push(candidate);
        }
    }
    if non_bridge.is_empty() {
        return Err(SelectError::Refused(anyhow!(
            "only local bridge private LAN address(es) found ({}); pass an explicit private IP on --cluster-listen",
            bridges.join(", ")
        )));
    }
    let first = &non_bridge[0];
    if !non_bridge.iter().all(|candidate| candidate.ip == first.ip) {
        return Err(SelectError::Refused(anyhow!(
            "multiple private LAN addresses, pass an explicit private IP on --cluster-listen"
        )));
    }
    // During running renewal without a selecting default route, only allow
    // fallback onto the enrolled interface (e.g. a DHCP address change); if
    // the enrolled address disappeared or moved to another interface, refuse
    // and wait rather than moving onto an unrelated interface (e.g. a VPN
    // during a short NIC flap) and sticking there.
    let selected = if let Some(enrolled) = enrolled {
        non_bridge
            .iter()
            .find(|candidate| candidate.interface == enrolled.interface)
            .ok_or_else(|| {
                SelectError::Refused(anyhow!(
                    "enrolled private LAN address {} on {} disappeared and no default route selects another interface; pass an explicit private IP on --cluster-listen",
                    enrolled.ip,
                    enrolled.interface
                ))
            })?
    } else {
        first
    };
    Ok(Selected {
        ip: selected.ip,
        interface: Some(selected.interface.clone()),
    })
}
