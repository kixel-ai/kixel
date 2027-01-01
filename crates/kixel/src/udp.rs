//! Explicit UDP proxying over kixel-net datagram flows.

use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

use crate::proxy::{
    DialMapping, ExposeMapping, PROXY_DIAL_TIMEOUT, Proxies, TARGET_TIMEOUT, Workers, serve,
};
use kixel_net::stream::RefuseCode;
use moq_relay::shutdown;

pub(crate) const UDP_MAX_SESSIONS: usize = 128;
const UDP_SESSION_QUEUE: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// IPv4/IPv6 UDP's maximum payload. QUIC datagram paths are commonly smaller,
// and kixel-net applies the current path limit when it drains each flow.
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

#[derive(Default)]
struct Sessions {
    entries: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
}

impl Sessions {
    fn retain_open(&mut self) {
        self.entries.retain(|_, send| !send.is_closed());
    }

    /// Returns a new session only when this packet must start a flow.
    fn dispatch(
        &mut self,
        client: SocketAddr,
        mut packet: Vec<u8>,
    ) -> Option<(Vec<u8>, mpsc::Receiver<Vec<u8>>)> {
        use mpsc::error::TrySendError;
        if let Some(send) = self.entries.get(&client) {
            match send.try_send(packet) {
                Ok(()) => return None,
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(%client, "dropping UDP packet for a full proxy session queue");
                    return None;
                }
                Err(TrySendError::Closed(unsent)) => {
                    self.entries.remove(&client);
                    packet = unsent;
                }
            }
        }
        if self.entries.len() >= UDP_MAX_SESSIONS {
            self.retain_open();
            if self.entries.len() >= UDP_MAX_SESSIONS {
                tracing::warn!(%client, limit = UDP_MAX_SESSIONS, "dropping UDP packet at session limit");
                return None;
            }
        }
        let (send, receive) = mpsc::channel(UDP_SESSION_QUEUE);
        self.entries.insert(client, send);
        Some((packet, receive))
    }
}

fn transient_packet(error: &io::Error) -> bool {
    // EMSGSIZE has no portable stable ErrorKind.
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::EMSGSIZE) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

struct TargetSocket {
    socket: UdpSocket,
    remaining: std::vec::IntoIter<SocketAddr>,
    replied: bool,
}

enum PacketAction {
    Retry,
    Drop,
    End,
}

impl TargetSocket {
    async fn connect(addresses: impl Iterator<Item = SocketAddr>) -> Result<Self> {
        let mut seen = std::collections::HashSet::new();
        let mut remaining = addresses
            .filter(|addr| seen.insert(*addr))
            .collect::<Vec<_>>()
            .into_iter();
        let socket = Self::next_socket(&mut remaining).await?;
        Ok(Self {
            socket,
            remaining,
            replied: false,
        })
    }

    async fn next_socket(remaining: &mut std::vec::IntoIter<SocketAddr>) -> Result<UdpSocket> {
        let mut last_error = None;
        for address in remaining {
            let bind = if address.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let connect = async {
                let socket = UdpSocket::bind(bind).await?;
                socket.connect(address).await?;
                io::Result::Ok(socket)
            };
            match connect.await {
                Ok(socket) => return Ok(socket),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no UDP target addresses")
            })
            .into())
    }

    async fn on_error(&mut self, error: io::Error) -> Result<PacketAction> {
        if !self.replied
            && matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            )
        {
            if self.remaining.len() == 0 {
                return Ok(PacketAction::End);
            }
            self.socket = Self::next_socket(&mut self.remaining).await?;
            return Ok(PacketAction::Retry);
        }
        if transient_packet(&error) {
            tracing::debug!(%error, "dropping UDP target packet");
            return Ok(PacketAction::Drop);
        }
        Err(error.into())
    }

    // Both initial sends and ICMP-triggered replays use the same error path.
    async fn send(&mut self, packet: &[u8]) -> Result<bool> {
        while let Err(error) = self.socket.send(packet).await {
            match self.on_error(error).await? {
                PacketAction::Retry => continue,
                PacketAction::End => return Ok(false),
                PacketAction::Drop => break,
            }
        }
        Ok(true)
    }
}

async fn connect_target(target: &str) -> Result<TargetSocket> {
    let addresses = tokio::net::lookup_host(target)
        .await
        .context("resolve UDP expose target")?;
    TargetSocket::connect(addresses).await
}

pub(crate) fn spawn_expose(
    mapping: ExposeMapping,
    flows: moq_relay::kixel::Flows,
    shutdown: shutdown::Observer,
    proxies: &mut Proxies,
) -> Result<()> {
    let path = moq_net::Path::new(&mapping.path).context("invalid UDP expose path")?;
    let target = address(&mapping.target).to_owned();
    ensure!(!target.is_empty(), "UDP expose target cannot be empty");
    let acceptor = flows
        .accept(kixel_net::stream::Claim::new(path))
        .context("claim exposed UDP path")?;
    let permits = Arc::new(tokio::sync::Semaphore::new(UDP_MAX_SESSIONS));
    proxies.tasks.spawn(serve(shutdown, async move |workers| {
        loop {
            tokio::task::consume_budget().await;
            let incoming = acceptor.accept().await;
            if incoming.protocol() != "udp" {
                incoming.refuse(RefuseCode::UNSUPPORTED_PROTOCOL);
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                incoming.refuse(RefuseCode::NO_CAPACITY);
                continue;
            };
            let target = target.clone();
            workers.spawn(async move {
                let _permit = permit;
                if let Err(error) = expose_udp(incoming, connect_target(&target)).await {
                    tracing::warn!(%error, %target, "UDP expose flow stopped");
                }
            });
        }
    }));
    Ok(())
}

async fn expose_udp(
    incoming: kixel_net::datagram::Incoming,
    connect: impl Future<Output = Result<TargetSocket>>,
) -> Result<()> {
    match time::timeout(TARGET_TIMEOUT, connect)
        .await
        .context("UDP target setup timed out")
        .and_then(|result| result)
    {
        Ok(target) => run_expose_flow(incoming.accept(), target).await,
        Err(error) => {
            incoming.refuse(RefuseCode::REFUSED);
            Err(error)
        }
    }
}

async fn run_expose_flow(flow: kixel_net::datagram::Flow, mut target: TargetSocket) -> Result<()> {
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
                if !target.send(&received).await? { return Ok(()); }
                if !target.replied { pending = Some(received); }
                idle.as_mut().reset(Instant::now() + UDP_IDLE_TIMEOUT);
            }
            received = target.socket.recv(&mut packet) => {
                let size = match received {
                    Ok(size) => size,
                    Err(error) => {
                        match target.on_error(error).await? {
                            PacketAction::Retry => {
                                if let Some(packet) = &pending && !target.send(packet).await? {
                                    return Ok(());
                                }
                            }
                            PacketAction::Drop => (),
                            PacketAction::End => return Ok(()),
                        }
                        continue;
                    }
                };
                target.replied = true;
                let max = flow.max_datagram_size();
                if size > max {
                    tracing::warn!(size, max, "UDP packet exceeds opening datagram limit; kixel-net will apply the current path limit");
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

/// Start a local UDP bind. A single flow is retained for each local client
/// address, with bounded channel capacity and idle eviction in the session task.
pub(crate) async fn spawn_dial(
    mapping: DialMapping,
    flows: moq_relay::kixel::Flows,
    shutdown: shutdown::Observer,
    proxies: &mut Proxies,
) -> Result<()> {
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
    #[cfg(test)]
    proxies.bound.push(socket.local_addr()?);
    proxies.tasks.spawn(serve(shutdown, async move |workers| {
        run_dial(socket, path, flows, workers).await
    }));
    Ok(())
}

async fn run_dial(
    socket: Arc<UdpSocket>,
    path: moq_net::Path,
    flows: moq_relay::kixel::Flows,
    workers: &mut Workers,
) -> Result<()> {
    let mut sessions = Sessions::default();
    let mut cleanup = time::interval(UDP_IDLE_TIMEOUT / 2);
    let mut packet = vec![0; UDP_MAX_PACKET];
    loop {
        tokio::select! {
            received = socket.recv_from(&mut packet) => {
                let (size, client) = match received {
                    Ok(packet) => packet,
                    Err(error) if transient_packet(&error) => continue,
                    Err(error) => return Err(error).context("receive local UDP packet"),
                };
                let Some((first, receive)) = sessions.dispatch(client, packet[..size].to_vec()) else { continue; };
                let socket = socket.clone();
                let path = path.clone();
                let flows = flows.clone();
                workers.spawn(async move {
                    if let Err(error) = run_dial_session(
                        flows, path, socket, client, first, receive,
                    )
                    .await
                    {
                        tracing::warn!(%error, %client, "UDP dial session stopped");
                    }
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
    bridge_flow_socket(flow, socket, client, local, UDP_IDLE_TIMEOUT).await
}

fn send_to_flow(flow: &kixel_net::datagram::Flow, packet: &[u8], client: SocketAddr) -> Result<()> {
    let max = flow.max_datagram_size();
    if packet.len() > max {
        tracing::warn!(%client, size = packet.len(), max, "UDP packet exceeds opening datagram limit; kixel-net will apply the current path limit");
    }
    flow.send(packet.to_vec())
        .map_err(|error| anyhow::anyhow!(error))
        .context("send UDP packet to kixel datagram")
}

async fn bridge_flow_socket(
    flow: kixel_net::datagram::Flow,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    mut local: mpsc::Receiver<Vec<u8>>,
    idle_timeout: Duration,
) -> Result<()> {
    let mut idle = std::pin::pin!(time::sleep(idle_timeout));
    loop {
        tokio::select! {
            received = kio::wait(|waiter| flow.poll_recv(waiter)) => {
                let Some(received) = received.context("receive kixel UDP datagram")? else { return Ok(()); };
                if received.len() > UDP_MAX_PACKET {
                    tracing::warn!(size = received.len(), max = UDP_MAX_PACKET, "dropping oversized UDP datagram from kixel");
                    continue;
                }
                if let Err(error) = socket.send_to(&received, client).await && !transient_packet(&error) {
                    return Err(error).context("send UDP packet to local client");
                }
                idle.as_mut().reset(Instant::now() + idle_timeout);
            }
            received = local.recv() => {
                let Some(received) = received else { return Ok(()); };
                send_to_flow(&flow, &received, client)?;
                idle.as_mut().reset(Instant::now() + idle_timeout);
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

#[cfg(test)]
mod test;
