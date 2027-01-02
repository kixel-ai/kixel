//! Explicit UDP proxying over kixel-net datagram flows.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Poll, Waker},
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::{
    net::UdpSocket,
    time::{self, Instant},
};

use crate::proxy::{
    DialMapping, ExposeMapping, FdBudget, Proxies, Workers, dial_timeout, serve, socket_error,
    target_timeout,
};
use kixel_net::stream::RefuseCode;
use kixel_proxy::{Address, PacketAction, Targets, fits_packet, max_packet};
use moq_relay::shutdown;

// Temporary per-mapping UDP expose cap until direct-batched-udp-proxy-hot-path removes it.
pub(crate) const UDP_MAX_SESSIONS: usize = 128;

fn idle_timeout() -> Duration {
    Duration::from_secs(kixel_proxy::idle_seconds())
}

fn encode(address: SocketAddr) -> Address {
    match address {
        SocketAddr::V4(a) => Address {
            ip: u32::from(*a.ip()).into(),
            port: a.port(),
            family: 4,
            scope: 0,
            flow: 0,
        },
        SocketAddr::V6(a) => Address {
            ip: u128::from(*a.ip()),
            port: a.port(),
            family: 6,
            scope: a.scope_id(),
            flow: a.flowinfo(),
        },
    }
}

fn decode(a: Address) -> SocketAddr {
    match a.family {
        4 => SocketAddr::from(((a.ip as u32).to_be_bytes(), a.port)),
        6 => std::net::SocketAddrV6::new(a.ip.into(), a.port, a.flow, a.scope).into(),
        _ => unreachable!("only encoded socket addresses are returned"),
    }
}

/// The listener alone changes membership. Its index holds one wakeable
/// handle per registration, shared with exactly one worker while live.
struct Sessions {
    core: kixel_proxy::Sessions,
    entries: HashMap<SocketAddr, kio::Lock<Mailbox>>,
}

struct Mailbox {
    session: kixel_proxy::Session,
    reader: Option<Waker>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            core: kixel_proxy::Sessions::new(),
            entries: HashMap::new(),
        }
    }
}

impl Sessions {
    fn retain_open(&mut self) {
        self.entries
            .retain(|_, handle| !self.core.reap(&handle.lock().session));
    }

    fn dispatch(&mut self, client: SocketAddr, packet: Vec<u8>) -> Option<(Vec<u8>, Receiver)> {
        use kixel_proxy::Dispatch;
        if let Some(handle) = self.entries.get(&client) {
            let mut mailbox = handle.lock();
            return match mailbox.session.dispatch(packet) {
                Dispatch::Queued => {
                    let reader = mailbox.reader.take();
                    drop(mailbox);
                    if let Some(reader) = reader {
                        reader.wake();
                    }
                    None
                }
                Dispatch::Full => {
                    drop(mailbox);
                    tracing::warn!(%client, "dropping UDP packet for a full proxy session queue");
                    None
                }
                Dispatch::Restart(first) => Some((first, Receiver(handle.clone()))),
            };
        }
        if self.core.full() {
            self.retain_open();
        }
        let Some(session) = self.core.open(encode(client)) else {
            tracing::warn!(%client, limit = self.entries.len(), "dropping UDP packet at session limit");
            return None;
        };
        let handle = kio::Lock::new(Mailbox {
            session,
            reader: None,
        });
        self.entries.insert(client, handle.clone());
        Some((packet, Receiver(handle)))
    }
}

struct Receiver(kio::Lock<Mailbox>);

impl Receiver {
    fn poll_recv(&mut self, waker: &Waker) -> Poll<Vec<u8>> {
        // Register under the queue lock so a concurrent enqueue cannot miss us.
        let mut mailbox = self.0.lock();
        if let Some(packet) = mailbox.session.receive() {
            return Poll::Ready(packet);
        }
        mailbox.reader = Some(waker.clone());
        Poll::Pending
    }

    fn recv(&mut self) -> impl Future<Output = Vec<u8>> {
        // Match the scheduling budget of Tokio's bounded channel.
        tokio::task::coop::cooperative(std::future::poll_fn(|cx| self.poll_recv(cx.waker())))
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // Covers the idle deadline, setup failure, cancellation and panic.
        let mut mailbox = self.0.lock();
        mailbox.session.expire();
        mailbox.reader = None;
    }
}

// EMSGSIZE has no portable stable ErrorKind.
fn message_too_large(error: &io::Error) -> bool {
    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::EMSGSIZE);
    #[cfg(windows)]
    return error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = error;
        false
    }
}

fn transient_packet(error: &io::Error) -> bool {
    kixel_proxy::transient(socket_error(error), message_too_large(error))
}

struct TargetSocket {
    socket: UdpSocket,
    targets: Targets,
}

impl TargetSocket {
    async fn connect(addresses: impl Iterator<Item = SocketAddr>) -> Result<Self> {
        let mut targets = Targets::new(addresses.map(encode).collect());
        let first = targets.next_target().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no UDP target addresses")
        })?;
        let socket = Self::next_socket(&mut targets, first).await?;
        Ok(Self { socket, targets })
    }

    async fn next_socket(targets: &mut Targets, mut next: Address) -> Result<UdpSocket> {
        loop {
            let address = decode(next);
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
                Err(error) => match targets.next_target() {
                    Some(address) => next = address,
                    None => return Err(error.into()),
                },
            }
        }
    }

    async fn on_error(&mut self, error: io::Error) -> Result<PacketAction> {
        let Some(action) = self
            .targets
            .packet_error(socket_error(&error), message_too_large(&error))
        else {
            return Err(error.into());
        };
        match action {
            PacketAction::Retry(address) => {
                self.socket = Self::next_socket(&mut self.targets, address).await?
            }
            PacketAction::Drop => tracing::debug!(%error, "dropping UDP target packet"),
            PacketAction::End => (),
        }
        Ok(action)
    }

    // Both initial sends and ICMP-triggered replays use the same error path.
    async fn send(&mut self, packet: &[u8]) -> Result<bool> {
        while let Err(error) = self.socket.send(packet).await {
            match self.on_error(error).await? {
                PacketAction::Retry(_) => continue,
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
    budget: Arc<FdBudget>,
    shutdown: shutdown::Observer,
    proxies: &mut Proxies,
) -> Result<()> {
    let path = mapping.path;
    let target = mapping.target;
    let acceptor = flows
        .accept(kixel_net::stream::Claim::new(path))
        .context("claim exposed UDP path")?;
    let permits = Arc::new(tokio::sync::Semaphore::new(UDP_MAX_SESSIONS));
    proxies.tasks.spawn(serve(shutdown, async move |workers| {
        loop {
            tokio::task::consume_budget().await;
            let incoming = acceptor.accept().await;
            if incoming.path() != incoming.prefix() {
                incoming.refuse(RefuseCode::UNROUTABLE);
                continue;
            }
            if !kixel_proxy::supports_udp(incoming.protocol().as_bytes()) {
                incoming.refuse(RefuseCode::UNSUPPORTED_PROTOCOL);
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                incoming.refuse(RefuseCode::NO_CAPACITY);
                continue;
            };
            let Some(fd_guard) = budget.try_acquire() else {
                incoming.refuse(RefuseCode::NO_CAPACITY);
                continue;
            };
            let target = target.clone();
            workers.spawn(async move {
                let _permit = permit;
                let _fd_guard = fd_guard;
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
    match time::timeout(target_timeout(), connect)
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
    let mut packet = vec![0; max_packet()];
    let mut idle = std::pin::pin!(time::sleep(idle_timeout()));
    let mut pending = None;
    loop {
        tokio::select! {
            received = kio::wait(|waiter| flow.poll_recv(waiter)) => {
                let Some(received) = received.context("receive kixel UDP datagram")? else { return Ok(()); };
                if !fits_packet(received.len()) {
                    tracing::warn!(size = received.len(), max = max_packet(), "dropping oversized UDP datagram from kixel");
                    continue;
                }
                if !target.send(&received).await? { return Ok(()); }
                if target.targets.awaiting_reply() { pending = Some(received); }
                idle.as_mut().reset(Instant::now() + idle_timeout());
            }
            received = target.socket.recv(&mut packet) => {
                let size = match received {
                    Ok(size) => size,
                    Err(error) => {
                        match target.on_error(error).await? {
                            PacketAction::Retry(_) => {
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
                target.targets.reply();
                let max = flow.max_datagram_size();
                if size > max {
                    tracing::warn!(size, max, "UDP packet exceeds opening datagram limit; kixel-net will apply the current path limit");
                }
                flow.send(packet[..size].to_vec())
                    .map_err(|error| anyhow::anyhow!(error))
                    .context("send target UDP packet to kixel")?;
                pending = None;
                idle.as_mut().reset(Instant::now() + idle_timeout());
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

/// Start a local UDP bind. A single flow is retained for each local client
/// address, with a bounded queue and idle eviction in the session task.
pub(crate) async fn spawn_dial(
    mapping: DialMapping,
    flows: moq_relay::kixel::Flows,
    shutdown: shutdown::Observer,
    proxies: &mut Proxies,
) -> Result<()> {
    let bind = mapping.bind;
    let socket = Arc::new(
        UdpSocket::bind(bind)
            .await
            .with_context(|| format!("bind UDP dial listener {bind}"))?,
    );
    let path = mapping.path;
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
    let mut cleanup = time::interval(idle_timeout() / 2);
    let mut packet = vec![0; max_packet()];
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
    local: Receiver,
) -> Result<()> {
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    let mut dialing = tokio::time::timeout(dial_timeout(), flows.dial(dial, None))
        .await
        .context("UDP flow dial timed out")?
        .context("UDP flow dial failed")?;
    let flow = tokio::time::timeout(
        dial_timeout(),
        kio::wait(|waiter| dialing.poll_accepted(waiter)),
    )
    .await
    .context("UDP flow accept timed out")?
    .context("UDP flow refused")?;
    send_to_flow(&flow, &first, client)?;
    bridge_flow_socket(flow, socket, client, local).await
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
    mut local: Receiver,
) -> Result<()> {
    let mut idle = std::pin::pin!(time::sleep(idle_timeout()));
    loop {
        tokio::select! {
            received = kio::wait(|waiter| flow.poll_recv(waiter)) => {
                let Some(received) = received.context("receive kixel UDP datagram")? else { return Ok(()); };
                if !fits_packet(received.len()) {
                    tracing::warn!(size = received.len(), max = max_packet(), "dropping oversized UDP datagram from kixel");
                    continue;
                }
                if let Err(error) = socket.send_to(&received, client).await && !transient_packet(&error) {
                    return Err(error).context("send UDP packet to local client");
                }
                idle.as_mut().reset(Instant::now() + idle_timeout());
            }
            received = local.recv() => {
                send_to_flow(&flow, &received, client)?;
                idle.as_mut().reset(Instant::now() + idle_timeout());
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

#[cfg(test)]
mod test;
