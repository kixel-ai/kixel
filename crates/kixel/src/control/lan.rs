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

pub(super) trait Detector: Send + Sync {
    fn detect(&self, family: IpAddr) -> Result<Candidates>;

    fn interval(&self) -> Duration {
        // Check at least as often as a disconnected node retries control.
        moq_net::reconnect::Backoff::default().max.unwrap()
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
        kixel_control::valid_bind(bind.port(), true),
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
    addresses.dedup();
    let candidates: Vec<u8> = (1..=addresses.len())
        .map(|index| u8::try_from(index).map_err(|_| anyhow::anyhow!("too many LAN addresses")))
        .collect::<Result<_>>()?;
    ensure!(
        !candidates.is_empty(),
        "no private LAN address for --cluster-listen"
    );
    let route = route
        .and_then(|ip| addresses.iter().position(|candidate| *candidate == ip))
        .map(|index| u8::try_from(index + 1))
        .transpose()?
        .unwrap_or(0);
    let selected = kixel_control::select_candidate(&candidates, route);
    let index = selected.checked_sub(1).map(usize::from).context(
        "multiple private LAN addresses, pass an explicit private IP on --cluster-listen",
    )?;
    addresses
        .get(index)
        .copied()
        .context("no private LAN address for --cluster-listen")
}
