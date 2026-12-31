//! Explicit UDP proxying over kixel-net datagram flows.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

use crate::proxy::{DialMapping, ExposeMapping, PROXY_DIAL_TIMEOUT};

const UDP_MAX_SESSIONS: usize = 128;
const UDP_SESSION_QUEUE: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// IPv4/IPv6 UDP's maximum payload. QUIC datagram paths are commonly smaller,
// and each flow's negotiated max is checked separately below.
const UDP_MAX_PACKET: usize = 65_507;

/// Whether a proxy endpoint uses UDP. The scheme is accepted on CLI mappings,
/// while the config file may use `protocol = "udp"` and an ordinary address.
pub(crate) fn is_udp(protocol: Option<&str>, endpoint: &str) -> Result<bool> {
    let scheme = endpoint
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .filter(|scheme| !scheme.is_empty());
    match (protocol, scheme) {
        (Some("udp"), Some("udp")) | (Some("udp"), None) | (None, Some("udp")) => Ok(true),
        (Some("tcp"), None) | (None, None) => Ok(false),
        (Some("tcp"), Some("tcp")) => Ok(false),
        (Some(protocol), _) => anyhow::bail!("unsupported proxy protocol {protocol:?}"),
        (None, Some(protocol)) => anyhow::bail!("unsupported proxy endpoint scheme {protocol:?}"),
    }
}

/// Remove an explicit proxy scheme before passing an address to Tokio.
pub(crate) fn address(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("udp://")
        .or_else(|| endpoint.strip_prefix("tcp://"))
        .unwrap_or(endpoint)
}

/// Normalize a config-file protocol into the endpoint scheme used by the runtime.
pub(crate) fn with_protocol(endpoint: String, protocol: Option<&str>) -> Result<String> {
    match protocol {
        None if endpoint.starts_with("tcp://") => {
            Ok(endpoint.trim_start_matches("tcp://").to_owned())
        }
        None => Ok(endpoint),
        Some("udp") if endpoint.starts_with("udp://") => Ok(endpoint),
        Some("udp") if !endpoint.contains("://") => Ok(format!("udp://{endpoint}")),
        Some("tcp") if endpoint.starts_with("tcp://") => {
            Ok(endpoint.trim_start_matches("tcp://").to_owned())
        }
        Some("tcp") if !endpoint.contains("://") => Ok(endpoint),
        Some(protocol) => anyhow::bail!("unsupported proxy protocol {protocol:?}"),
    }
}

struct Session {
    send: mpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

struct Sessions {
    entries: HashMap<SocketAddr, Session>,
}

struct TargetSocket {
    socket: UdpSocket,
    addresses: Vec<SocketAddr>,
    next: usize,
}

impl TargetSocket {
    async fn reconnect_next(&mut self) -> Result<bool> {
        while let Some(address) = self.addresses.get(self.next).copied() {
            self.next += 1;
            let bind = if address.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = match UdpSocket::bind(bind).await {
                Ok(socket) => socket,
                Err(error) => {
                    tracing::warn!(%error, %address, "bind UDP expose fallback socket failed");
                    continue;
                }
            };
            match socket.connect(address).await {
                Ok(()) => {
                    self.socket = socket;
                    return Ok(true);
                }
                Err(error) => {
                    tracing::warn!(%error, %address, "connect UDP expose fallback target failed");
                }
            }
        }
        Ok(false)
    }
}

impl Sessions {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn retain_open(&mut self) {
        self.entries
            .retain(|_, session| !session.closed.load(Ordering::Acquire));
    }

    fn get(&self, client: &SocketAddr) -> Option<&Session> {
        self.entries.get(client)
    }

    fn insert(&mut self, client: SocketAddr, session: Session) -> bool {
        if self.entries.len() >= UDP_MAX_SESSIONS {
            return false;
        }
        self.entries.insert(client, session);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Start an exposed UDP target. Every accepted flow gets its own connected
/// local socket, so packets cannot cross between independent flows.
pub(crate) fn spawn_expose(mapping: ExposeMapping, flows: moq_relay::kixel::Flows) -> Result<()> {
    let path = moq_net::Path::new(&mapping.path).context("invalid UDP expose path")?;
    let target = address(&mapping.target).to_owned();
    ensure!(!target.is_empty(), "UDP expose target cannot be empty");
    let acceptor = flows
        .accept(kixel_net::stream::Claim::new(path))
        .context("claim exposed UDP path")?;
    tokio::spawn(async move {
        loop {
            let incoming = acceptor.accept().await;
            if incoming.protocol() != "udp" {
                tracing::warn!(protocol = %incoming.protocol(), "refusing non-UDP flow on UDP expose");
                incoming.refuse(kixel_net::stream::RefuseCode::UNSUPPORTED_PROTOCOL);
                continue;
            }
            let flow = incoming.accept();
            let target = target.clone();
            tokio::spawn(async move {
                if let Err(error) = run_expose_flow(flow, &target).await {
                    tracing::warn!(%error, %target, "UDP expose flow stopped");
                }
            });
        }
    });
    Ok(())
}

async fn run_expose_flow(flow: kixel_net::datagram::Flow, target: &str) -> Result<()> {
    let mut target = tokio::time::timeout(PROXY_DIAL_TIMEOUT, connect_target(target))
        .await
        .context("UDP expose target connect timed out")??;
    let mut packet = vec![0; UDP_MAX_PACKET];
    let mut idle = std::pin::pin!(time::sleep(UDP_IDLE_TIMEOUT));
    let mut pending = None;
    loop {
        tokio::select! {
            received = kio::wait(|waiter| flow.poll_recv(waiter)) => {
                let Some(received) = received.context("receive kixel UDP datagram")? else { return Ok(()); };
                if received.len() > UDP_MAX_PACKET {
                    tracing::warn!(size = received.len(), max = UDP_MAX_PACKET, "dropping oversized UDP datagram from kixel");
                    continue;
                }
                loop {
                    match target.socket.send(&received).await {
                        Ok(_) => {
                            pending = Some(received.to_vec());
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                            if target.reconnect_next().await? {
                                continue;
                            }
                            tracing::warn!(%error, "UDP expose target refused a packet");
                            break;
                        }
                        Err(error) => return Err(error).context("send UDP packet to exposed target"),
                    }
                }
                idle.as_mut().reset(Instant::now() + UDP_IDLE_TIMEOUT);
            }
            received = target.socket.recv_from(&mut packet) => {
                let size = match received {
                    Ok((size, _)) => size,
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        if target.reconnect_next().await? {
                            if let Some(packet) = pending.as_deref() {
                                let _ = target.socket.send(packet).await;
                            }
                            continue;
                        }
                        tracing::warn!(%error, "UDP expose target refused a packet");
                        continue;
                    }
                    Err(error) => return Err(error).context("receive UDP target packet"),
                };
                let max = flow.max_datagram_size();
                if size > max {
                    tracing::warn!(size, max, "dropping oversized UDP packet for kixel datagram");
                    continue;
                }
                flow.send(packet[..size].to_vec())
                    .map_err(|error| anyhow::anyhow!(error))
                    .context("send target UDP packet to kixel")?;
                pending = None;
                idle.as_mut().reset(Instant::now() + UDP_IDLE_TIMEOUT);
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

async fn connect_target(target: &str) -> Result<TargetSocket> {
    let addresses: Vec<_> = tokio::net::lookup_host(target)
        .await
        .with_context(|| format!("resolve UDP expose target {target}"))?
        .collect();
    let mut last_error = None;
    for (index, address) in addresses.iter().enumerate() {
        let bind = if address.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = match UdpSocket::bind(bind).await {
            Ok(socket) => socket,
            Err(error) => {
                last_error = Some(anyhow::anyhow!(error).context("bind UDP expose socket"));
                continue;
            }
        };
        match socket.connect(address).await {
            Ok(()) => {
                return Ok(TargetSocket {
                    socket,
                    addresses,
                    next: index + 1,
                });
            }
            Err(error) => {
                last_error = Some(
                    anyhow::anyhow!(error)
                        .context(format!("connect UDP expose target {target} at {address}")),
                );
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| anyhow::anyhow!("UDP expose target {target} has no addresses")))
}

/// Start a local UDP bind. A single flow is retained for each local client
/// address, with bounded channel capacity and idle eviction in the session task.
pub(crate) async fn spawn_dial(mapping: DialMapping, flows: moq_relay::kixel::Flows) -> Result<()> {
    let bind = address(&mapping.bind);
    let bind: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid UDP dial bind address {bind:?}"))?;
    let socket = Arc::new(
        UdpSocket::bind(bind)
            .await
            .with_context(|| format!("bind UDP dial listener {bind}"))?,
    );
    let path = moq_net::Path::new(&mapping.path).context("invalid UDP dial path")?;
    tokio::spawn(async move {
        if let Err(error) = run_dial(socket, path, flows).await {
            tracing::error!(%error, "UDP dial listener stopped");
        }
    });
    Ok(())
}

async fn run_dial(
    socket: Arc<UdpSocket>,
    path: moq_net::Path,
    flows: moq_relay::kixel::Flows,
) -> Result<()> {
    let mut sessions = Sessions::new();
    let mut cleanup = time::interval(UDP_IDLE_TIMEOUT / 2);
    let mut packet = vec![0; UDP_MAX_PACKET];
    loop {
        tokio::select! {
            received = socket.recv_from(&mut packet) => {
                let (size, client) = received.context("receive local UDP packet")?;
                sessions.retain_open();
                if let Some(session) = sessions.get(&client) {
                    if session.send.try_send(packet[..size].to_vec()).is_err() {
                        tracing::warn!(%client, "dropping UDP packet for a full proxy session queue");
                    }
                    continue;
                }
                let (send, receive) = mpsc::channel(UDP_SESSION_QUEUE);
                let closed = Arc::new(AtomicBool::new(false));
                if !sessions.insert(client, Session { send, closed: closed.clone() }) {
                    tracing::warn!(%client, limit = UDP_MAX_SESSIONS, "dropping UDP packet at session limit");
                    continue;
                }
                let first = packet[..size].to_vec();
                let socket = socket.clone();
                let path = path.clone();
                let flows = flows.clone();
                tokio::spawn(async move {
                    if let Err(error) = run_dial_session(
                        flows, path, socket, client, first, receive,
                    )
                    .await
                    {
                        tracing::warn!(%error, %client, "UDP dial session stopped");
                    }
                    closed.store(true, Ordering::Release);
                });
            }
            _ = cleanup.tick() => {
                sessions.retain_open();
            }
        }
    }
}

async fn run_dial_session(
    flows: moq_relay::kixel::Flows,
    path: moq_net::Path,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    first: Vec<u8>,
    local: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    let mut dialing = tokio::time::timeout(PROXY_DIAL_TIMEOUT, flows.dial(dial, None))
        .await
        .context("UDP flow dial timed out")?
        .context("UDP flow dial failed")?;
    let flow = tokio::time::timeout(
        PROXY_DIAL_TIMEOUT,
        kio::wait(|waiter| dialing.poll_accepted(waiter)),
    )
    .await
    .context("UDP flow accept timed out")?
    .context("UDP flow refused")?;
    send_to_flow(&flow, &first, client)?;
    bridge_flow_socket(flow, socket, Some((client, local)), UDP_IDLE_TIMEOUT).await
}

fn send_to_flow(flow: &kixel_net::datagram::Flow, packet: &[u8], client: SocketAddr) -> Result<()> {
    send_to_flow_with_max(flow, packet, flow.max_datagram_size(), client)
}

fn send_to_flow_with_max(
    flow: &kixel_net::datagram::Flow,
    packet: &[u8],
    max: usize,
    client: SocketAddr,
) -> Result<()> {
    if packet.len() > max {
        tracing::warn!(%client, size = packet.len(), max, "dropping oversized UDP packet for kixel datagram");
        return Ok(());
    }
    flow.send(packet.to_vec())
        .map_err(|error| anyhow::anyhow!(error))
        .context("send UDP packet to kixel datagram")
}

async fn bridge_flow_socket(
    flow: kixel_net::datagram::Flow,
    socket: Arc<UdpSocket>,
    local: Option<(SocketAddr, mpsc::Receiver<Vec<u8>>)>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut packet = vec![0; UDP_MAX_PACKET];
    let mut idle = std::pin::pin!(time::sleep(idle_timeout));
    let mut local = local;
    loop {
        tokio::select! {
            received = kio::wait(|waiter| flow.poll_recv(waiter)) => {
                let Some(received) = received.context("receive kixel UDP datagram")? else { return Ok(()); };
                if received.len() > UDP_MAX_PACKET {
                    tracing::warn!(size = received.len(), max = UDP_MAX_PACKET, "dropping oversized UDP datagram from kixel");
                    continue;
                }
                if let Some((client, _)) = local.as_ref() {
                    socket.send_to(&received, *client).await.context("send UDP packet to local client")?;
                } else {
                    if let Err(error) = socket.send(&received).await {
                        if error.kind() == std::io::ErrorKind::ConnectionRefused {
                            tracing::warn!(%error, "UDP expose target refused a packet");
                            continue;
                        }
                        return Err(error).context("send UDP packet to exposed target");
                    }
                }
                idle.as_mut().reset(Instant::now() + idle_timeout);
            }
            received = socket.recv_from(&mut packet), if local.is_none() => {
                let (size, _) = match received {
                    Ok(received) => received,
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        tracing::warn!(%error, "UDP expose target refused a packet");
                        continue;
                    }
                    Err(error) => return Err(error).context("receive UDP target packet"),
                };
                let max = flow.max_datagram_size();
                if size > max {
                    tracing::warn!(size, max, "dropping oversized UDP packet for kixel datagram");
                    continue;
                }
                flow.send(packet[..size].to_vec()).map_err(|error| anyhow::anyhow!(error)).context("send target UDP packet to kixel")?;
                idle.as_mut().reset(Instant::now() + idle_timeout);
            }
            received = async {
                match local.as_mut() {
                    Some((_, receiver)) => receiver.recv().await,
                    None => None,
                }
            }, if local.is_some() => {
                let Some(received) = received else { return Ok(()); };
                if let Some((client, _)) = local.as_ref() {
                    send_to_flow(&flow, &received, *client)?;
                }
                idle.as_mut().reset(Instant::now() + idle_timeout);
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn endpoint_protocols_are_explicit_and_normalized() {
        assert!(is_udp(None, "udp://127.0.0.1:1").unwrap());
        assert!(is_udp(Some("udp"), "127.0.0.1:1").unwrap());
        assert!(!is_udp(Some("tcp"), "127.0.0.1:1").unwrap());
        assert_eq!(address("udp://127.0.0.1:1"), "127.0.0.1:1");
        assert_eq!(
            with_protocol("127.0.0.1:1".into(), Some("udp")).unwrap(),
            "udp://127.0.0.1:1"
        );
        assert_eq!(
            with_protocol("tcp://127.0.0.1:1".into(), Some("tcp")).unwrap(),
            "127.0.0.1:1"
        );
        assert_eq!(
            with_protocol("tcp://127.0.0.1:1".into(), None).unwrap(),
            "127.0.0.1:1"
        );
        assert!(with_protocol("127.0.0.1:1".into(), Some("sctp")).is_err());
    }

    #[tokio::test]
    async fn oversized_packets_are_dropped_before_flow_send() {
        kio::clock::host_time();
        let (switch, timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
        tokio::spawn(timers.run());
        let path = moq_net::Path::new("oversized").expect("path");
        let acceptor = switch
            .accept(kixel_net::stream::Claim::new(path.clone()))
            .expect("claim");
        let mut dialing = kio::wait(|waiter| {
            switch.poll_dial(
                &kixel_net::stream::Dial::new(path.clone()).with_protocol("udp"),
                waiter,
            )
        })
        .await
        .expect("dial");
        let incoming = acceptor.accept().await;
        let accepted = incoming.accept();
        let dialed = kio::wait(|waiter| dialing.poll_accepted(waiter))
            .await
            .expect("accepted");
        send_to_flow_with_max(
            &dialed,
            &[0_u8; 2],
            1,
            "127.0.0.1:1".parse().expect("client address"),
        )
        .expect("oversized packets are dropped cleanly");
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                kio::wait(|waiter| accepted.poll_recv(waiter)),
            )
            .await
            .is_err(),
            "oversized packet reached the flow"
        );
    }

    #[tokio::test]
    async fn idle_flow_is_evicted_without_local_traffic() {
        kio::clock::host_time();
        let (switch, timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
        tokio::spawn(timers.run());
        let path = moq_net::Path::new("idle").expect("path");
        let acceptor = switch
            .accept(kixel_net::stream::Claim::new(path.clone()))
            .expect("claim");
        let mut dialing = kio::wait(|waiter| {
            switch.poll_dial(
                &kixel_net::stream::Dial::new(path.clone()).with_protocol("udp"),
                waiter,
            )
        })
        .await
        .expect("dial");
        let incoming = acceptor.accept().await;
        let accepted = incoming.accept();
        let dialed = kio::wait(|waiter| dialing.poll_accepted(waiter))
            .await
            .expect("accepted");
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind socket"));
        bridge_flow_socket(dialed, socket, None, Duration::from_millis(1))
            .await
            .expect("idle flow closes cleanly");
        drop(accepted);
    }

    #[test]
    fn session_table_caps_clients_and_reclaims_closed_flows() {
        let mut sessions = Sessions::new();
        let mut closed = Vec::new();
        for port in 0..UDP_MAX_SESSIONS {
            let (send, _receive) = mpsc::channel(UDP_SESSION_QUEUE);
            let done = Arc::new(AtomicBool::new(false));
            closed.push(done.clone());
            assert!(sessions.insert(
                SocketAddr::from(([127, 0, 0, 1], port as u16)),
                Session { send, closed: done },
            ));
        }
        assert_eq!(sessions.len(), UDP_MAX_SESSIONS);
        let (send, _receive) = mpsc::channel(UDP_SESSION_QUEUE);
        assert!(!sessions.insert(
            SocketAddr::from(([127, 0, 0, 1], 65_535)),
            Session {
                send,
                closed: Arc::new(AtomicBool::new(false)),
            },
        ));
        closed[0].store(true, Ordering::Release);
        sessions.retain_open();
        assert_eq!(sessions.len(), UDP_MAX_SESSIONS - 1);
    }
}
