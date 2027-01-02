//! Keep the listener wildcard while advertising exactly one private address.
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::Duration,
};

use anyhow::{Context, Result, ensure};

use super::identity::private;

pub(super) struct Candidates {
    pub addresses: Vec<IpAddr>,
    pub route: Option<IpAddr>,
}

/// How often control-mode nodes poll interface addresses and wall-clock renewal deadlines.
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(5);

pub(super) trait Detector: Send + Sync {
    fn detect(&self, family: IpAddr) -> Result<Candidates>;

    fn interval(&self) -> Duration {
        POLL_INTERVAL
    }
}

pub(super) struct System;

pub(super) fn interfaces() -> Result<Vec<IpAddr>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .filter(if_addrs::Interface::is_oper_up)
        .map(|interface| interface.ip())
        .collect())
}

impl Detector for System {
    fn detect(&self, family: IpAddr) -> Result<Candidates> {
        let addresses = interfaces()?;
        // UDP connect asks the kernel for a source address without sending
        // anything. A LAN with no route off-link can still have one candidate.
        let route = UdpSocket::bind((family, 0))
            .and_then(|socket| {
                if family.is_ipv4() {
                    socket.connect("192.0.2.1:9")?;
                } else {
                    // Toward a global address the kernel prefers a global
                    // source, which is never eligible. Ask for a ULA.
                    socket.connect("[fd00::1]:9")?;
                }
                Ok(socket.local_addr()?.ip())
            })
            .ok();
        Ok(Candidates { addresses, route })
    }
}

pub(super) fn advertised(bind: SocketAddr, detector: &dyn Detector) -> Result<IpAddr> {
    ensure!(
        bind.port() != 0,
        "--control requires a nonzero --cluster-listen port"
    );
    let family = bind.ip();
    if !family.is_unspecified() {
        ensure!(
            private(family),
            "--control requires a private --cluster-listen IP"
        );
        return Ok(family);
    }
    let Candidates {
        mut addresses,
        route,
    } = detector.detect(family)?;
    addresses.retain(|ip| ip.is_ipv4() == family.is_ipv4() && private(*ip));
    if let Some(ip) = route
        && addresses.contains(&ip)
    {
        return Ok(ip);
    }
    let first = *addresses
        .first()
        .context("no private LAN address for --cluster-listen")?;
    ensure!(
        addresses.iter().all(|ip| *ip == first),
        "multiple private LAN addresses, pass an explicit private IP on --cluster-listen"
    );
    Ok(first)
}
