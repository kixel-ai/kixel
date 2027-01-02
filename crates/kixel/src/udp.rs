//! Explicit UDP proxying over kixel-net datagram flows.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

mod socket;
use anyhow::{Context, Result};
use arrayvec::ArrayVec;
use bytes::Bytes;
use socket::{Socket, WIDTH};
use std::task::Poll;
use tokio::{
    net::UdpSocket,
    time::{self, Instant},
};

use crate::proxy::{
    DialMapping, ExposeMapping, FdBudget, Proxies, Workers, dial_timeout, serve, socket_error,
    target_timeout,
};
use kixel_net::{datagram::Flow, stream::RefuseCode};
use kixel_proxy::{Address, PacketAction, Targets, fits_packet, max_packet};
use moq_relay::shutdown;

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

// Only the listener inserts. The worker owns the registration even before
// its first poll. A retired map entry must never keep a flow (or its peer
// slot) alive, even while another thread has the table pinned.
#[derive(Clone, Default)]
pub(crate) struct Sessions(Arc<papaya::HashMap<SocketAddr, Weak<Client>>>);

#[cfg(test)]
impl Sessions {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

struct Registration {
    sessions: Sessions,
    addr: SocketAddr,
    client: Arc<Client>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = self.sessions.0.pin().remove_if(&self.addr, |_, old| {
            std::ptr::eq(old.as_ptr(), Arc::as_ptr(&self.client))
        });
    }
}

struct Client {
    handshake: kio::Mutex<kixel_proxy::Session>,
    flow: OnceLock<Live>,
    activity: Activity,
}

// Nanoseconds from a monotonic origin. The timer only visits the wheel
// again when its previous deadline fires. A racing packet either extends
// the deadline or sees CLOSED and starts a new dial.
struct Activity {
    origin: Instant,
    last: AtomicU64,
}

impl Activity {
    const CLOSED: u64 = u64::MAX;

    fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) -> bool {
        let now = self.origin.elapsed().as_nanos() as u64;
        self.last.fetch_max(now, Relaxed) != Self::CLOSED
    }

    async fn idle(&self) {
        let mut deadline = self.origin + idle_timeout();
        loop {
            time::sleep_until(deadline).await;
            let last = self.last.load(Relaxed);
            let active = self.origin + Duration::from_nanos(last);
            if kixel_proxy::expired(active.elapsed().as_secs())
                && self
                    .last
                    .compare_exchange(last, Self::CLOSED, Relaxed, Relaxed)
                    .is_ok()
            {
                return;
            }
            deadline = active + idle_timeout();
        }
    }
}

impl Registration {
    fn accept(&self, flow: Flow, first: Vec<u8>) -> Result<()> {
        let live = Live::new(flow);
        live.send(first, Some(self.addr))?;
        self.client.publish(live, self.addr)
    }
}

impl Client {
    fn publish(&self, live: Live, addr: SocketAddr) -> Result<()> {
        let mut handshake = self.handshake.lock();
        // ACCEPT makes the session live. Publish after the last send attempt
        // (FIFO), even if the peer closed during the flush. A listener may
        // already hold this client while the worker is returning the error.
        let flushed = handshake.accept().map(|p| live.send(p, Some(addr)));
        self.flow.set(live).expect("one worker per client");
        flushed.transpose()?;
        self.activity.touch();
        Ok(())
    }
}

fn dispatch(
    sessions: &Sessions,
    addr: SocketAddr,
    packet: Vec<u8>,
) -> Option<(Registration, Vec<u8>)> {
    let table = sessions.0.pin();
    if let Some(client) = table.get(&addr).and_then(Weak::upgrade)
        && client.activity.touch()
    {
        let packet = if client.flow.get().is_some() {
            packet
        } else {
            match client.handshake.lock().dispatch(packet) {
                kixel_proxy::Dispatch::Queued => return None,
                kixel_proxy::Dispatch::Full => {
                    tracing::warn!(client = %addr, "dropping UDP packet for a full proxy handshake");
                    return None;
                }
                kixel_proxy::Dispatch::Send(packet) => packet,
            }
        };
        // A panicking worker can unwind between ACCEPT and publication.
        let flow = client.flow.get()?;
        if let Err(error) = flow.send(packet, Some(addr)) {
            tracing::debug!(%error, client = %addr, "UDP flow closed");
        }
        return None;
    }
    let client = Arc::new(Client {
        handshake: kio::Mutex::new(kixel_proxy::Session::dialing()),
        flow: OnceLock::new(),
        activity: Activity::new(),
    });
    table.insert(addr, Arc::downgrade(&client));
    Some((
        Registration {
            sessions: sessions.clone(),
            addr,
            client,
        },
        packet,
    ))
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
    socket: Option<Socket>,
    targets: Targets,
    multiple: bool,
}

impl TargetSocket {
    fn socket(&self) -> &Socket {
        self.socket.as_ref().expect("connected outside failover")
    }

    async fn connect(addresses: impl Iterator<Item = SocketAddr>) -> Result<Self> {
        let addresses: Vec<_> = addresses.map(encode).collect();
        let multiple = addresses.len() > 1;
        let mut targets = Targets::new(addresses);
        let first = targets.next_target().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no UDP target addresses")
        })?;
        let socket = Self::next_socket(&mut targets, first).await?;
        Ok(Self {
            socket: Some(socket),
            targets,
            multiple,
        })
    }

    async fn next_socket(targets: &mut Targets, mut next: Address) -> Result<Socket> {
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
                Socket::new(socket)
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
                // Retire the old descriptor before using its budget for the next.
                self.socket.take();
                self.socket = Some(Self::next_socket(&mut self.targets, address).await?)
            }
            PacketAction::Drop => tracing::debug!(%error, "dropping UDP target packet"),
            PacketAction::End => (),
        }
        Ok(action)
    }

    // Both initial sends and ICMP-triggered replays use the same error path.
    async fn send(&mut self, packet: &[u8]) -> Result<bool> {
        while let Err(error) = self.socket().io.send(packet).await {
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
            let Some(fd_guard) = budget.try_acquire() else {
                incoming.refuse(RefuseCode::NO_CAPACITY);
                continue;
            };
            let target = target.clone();
            workers.spawn(async move {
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

// Only take the packets for one syscall. Keep a short write's tail here
// across readiness waits, even if the other direction wins the select.
#[derive(Default)]
struct Outgoing {
    // Each worker reads exactly one flow. Keep its waiter registered across
    // socket turns, including when the other direction wins the select.
    waiter: Option<kio::Waiter>,
    packets: ArrayVec<Bytes, WIDTH>,
    offset: usize,
}

impl Outgoing {
    fn push(&mut self, packet: Bytes) {
        if fits_packet(packet.len()) {
            self.packets.push(packet);
        } else {
            tracing::warn!(
                size = packet.len(),
                max = max_packet(),
                "dropping oversized UDP datagram from kixel"
            );
        }
    }

    async fn send(
        &mut self,
        flow: &Flow,
        socket: &Socket,
        addr: Option<SocketAddr>,
        width: usize,
    ) -> Result<Option<io::Result<usize>>> {
        if self.offset == self.packets.len() {
            self.packets.clear();
            self.offset = 0;
            let recv = std::future::poll_fn(|cx| {
                let waker = cx.waker();
                if self
                    .waiter
                    .as_ref()
                    .is_some_and(|w| !w.waker().will_wake(waker))
                {
                    self.waiter = None;
                }
                flow.poll_recv(
                    self.waiter
                        .get_or_insert_with(|| kio::Waiter::new(waker.clone())),
                )
            });
            let first = tokio::task::coop::cooperative(recv)
                .await
                .context("receive kixel UDP datagram")?;
            let Some(first) = first else { return Ok(None) };
            self.push(first);
            let noop = kio::Waiter::noop();
            for _ in 1..width {
                // Closed/reset is sticky. Deliver this prefix before observing it.
                let Poll::Ready(Ok(Some(next))) = flow.poll_recv(&noop) else {
                    break;
                };
                self.push(next);
            }
            if self.packets.is_empty() {
                return Ok(Some(Ok(0)));
            }
        }
        Ok(Some(socket.send(&self.packets[self.offset..], addr).await))
    }

    fn advance(&mut self, count: usize) {
        self.offset += count;
    }
}

async fn run_expose_flow(flow: Flow, mut target: TargetSocket) -> Result<()> {
    let activity = Activity::new();
    let mut idle = std::pin::pin!(activity.idle());
    let mut pending = None;
    let mut outgoing = Outgoing::default();
    let live = Live::new(flow);
    loop {
        // Until a candidate answers, observe ICMP between individual sends.
        // Otherwise a successful GSO call can lose an entire burst on the
        // first address while only the last packet is available for replay.
        let width = if target.multiple && target.targets.awaiting_reply() {
            1
        } else {
            WIDTH
        };
        tokio::select! {
            sent = outgoing.send(&live.flow, target.socket(), None, width) => {
                match sent? {
                    None => return Ok(()),
                    Some(Ok(0)) => continue,
                    Some(Ok(n)) => {
                        outgoing.advance(n);
                        if target.targets.awaiting_reply() {
                            pending = Some(outgoing.packets[outgoing.offset-1].clone());
                        }
                    }
                    Some(Err(error)) => match target.on_error(error).await? {
                        PacketAction::Retry(_) => continue,
                        PacketAction::Drop => outgoing.advance(1),
                        PacketAction::End => return Ok(()),
                    }
                }
            }
            received = target.socket().receive(|_, packet| {
                live.send(packet.to_vec(), None).map_err(io::Error::other)
            }) => {
                if let Err(error) = received {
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
                target.targets.reply();
                pending = None;
            }
            _ = &mut idle => return Ok(()),
        }
        activity.touch();
    }
}

/// Start a local UDP bind. A single flow is retained for each local client
/// address, with buffering only until ACCEPT and idle eviction in the worker.
pub(crate) async fn spawn_dial(
    mapping: DialMapping,
    flows: moq_relay::kixel::Flows,
    shutdown: shutdown::Observer,
    proxies: &mut Proxies,
) -> Result<()> {
    let bind = mapping.bind;
    let socket = Arc::new(Socket::new(
        UdpSocket::bind(bind)
            .await
            .with_context(|| format!("bind UDP dial listener {bind}"))?,
    )?);
    let path = mapping.path;
    proxies.bound.push(socket.io.local_addr()?);
    let sessions = Sessions::default();
    #[cfg(test)]
    proxies.udp_sessions.push(sessions.clone());
    proxies.tasks.spawn(serve(shutdown, async move |workers| {
        run_dial(socket, path, flows, workers, sessions).await
    }));
    Ok(())
}

async fn run_dial(
    socket: Arc<Socket>,
    path: moq_net::Path,
    flows: moq_relay::kixel::Flows,
    workers: &mut Workers,
    sessions: Sessions,
) -> Result<()> {
    loop {
        let result = socket
            .receive(|client, packet| {
                let Some((registration, first)) = dispatch(&sessions, client, packet.to_vec())
                else {
                    return Ok(());
                };
                let socket = socket.clone();
                let path = path.clone();
                let flows = flows.clone();
                workers.spawn(async move {
                    if let Err(error) =
                        run_dial_session(flows, path, socket, first, registration).await
                    {
                        tracing::warn!(%error, %client, "UDP dial session stopped");
                    }
                });
                Ok(())
            })
            .await;
        if let Err(error) = result
            && !transient_packet(&error)
        {
            return Err(error).context("receive local UDP packet");
        }
    }
}

async fn run_dial_session(
    flows: moq_relay::kixel::Flows,
    path: moq_net::Path,
    socket: Arc<Socket>,
    first: Vec<u8>,
    registration: Registration,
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
    registration.accept(flow, first)?;
    bridge_flow_socket(socket, registration).await
}

#[derive(Debug)]
struct Live {
    flow: Flow,
    opening_max: usize,
}

impl Live {
    fn new(flow: Flow) -> Self {
        // The opening limit is advisory and fixed. Only the link knows its
        // current MTU. Avoid taking the send-half lock twice on every packet.
        let opening_max = flow.max_datagram_size();
        Self { flow, opening_max }
    }

    fn send(
        &self,
        packet: Vec<u8>,
        client: Option<SocketAddr>,
    ) -> Result<(), kixel_net::stream::Error> {
        if packet.len() > self.opening_max {
            tracing::warn!(
                size = packet.len(),
                max = self.opening_max,
                ?client,
                "UDP packet exceeds opening datagram limit; kixel-net will apply the current path limit"
            );
        }
        self.flow.send(packet)
    }
}

async fn bridge_flow_socket(socket: Arc<Socket>, registration: Registration) -> Result<()> {
    let client = &registration.client;
    let live = client.flow.get().expect("accepted");
    let mut idle = std::pin::pin!(client.activity.idle());
    let mut outgoing = Outgoing::default();
    loop {
        tokio::select! {
            sent = outgoing.send(&live.flow, &socket, Some(registration.addr), WIDTH) => {
                match sent? {
                    None => return Ok(()),
                    Some(Ok(0)) => continue,
                    Some(Ok(n)) => outgoing.advance(n),
                    Some(Err(error)) if transient_packet(&error) => outgoing.advance(1),
                    Some(Err(error)) => return Err(error).context("send UDP packet to local client"),
                }
                client.activity.touch();
            }
            _ = &mut idle => return Ok(()),
        }
    }
}

#[cfg(test)]
mod test;
