//! TCP proxying over kixel-net tunnels.

use anyhow::{Context, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use kixel_net::stream::RefuseCode;
use kixel_proxy::{AcceptAction, ConnectRefuse, SocketError};
use moq_net::transport::poll::{Chunks as _, SendStream as _};
use moq_relay::shutdown;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::io::AsyncWrite;
use tokio::{net::TcpStream, sync::Notify, task::JoinSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
pub struct ExposeMapping {
    pub protocol: ProxyProtocol,
    pub path: moq_net::Path,
    pub target: String,
}

#[derive(Clone, Debug)]
pub struct DialMapping {
    pub protocol: ProxyProtocol,
    pub path: moq_net::Path,
    pub bind: std::net::SocketAddr,
}

#[derive(Clone, Debug, Default)]
pub struct ProxyConfig {
    pub expose: Vec<ExposeMapping>,
    pub dial: Vec<DialMapping>,
}

// Independent limits for the node tests (including the control fixtures).
#[cfg(test)]
pub(crate) const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn dial_timeout() -> Duration {
    Duration::from_secs(kixel_proxy::timeouts().dial)
}

pub(crate) fn target_timeout() -> Duration {
    Duration::from_secs(kixel_proxy::timeouts().target)
}

/// Raise the process soft `RLIMIT_NOFILE` toward its hard limit at startup so
/// high-concurrency proxies are bounded by the OS limit rather than a low
/// inherited soft default (e.g. 256 on macOS or 1024 on older Linux).
pub(crate) fn raise_nofile_limit() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        const MAX_SOFT_NOFILE: u64 = 1_048_576;
        let lim = getrlimit(Resource::Nofile);
        let max = lim
            .maximum
            .map_or(MAX_SOFT_NOFILE, |m| m.min(MAX_SOFT_NOFILE));
        let current = match lim.current {
            Some(current) if current < max => current,
            _ => return,
        };
        // On macOS, `maximum` can be `None` (infinity) while `setrlimit` rejects
        // values above `kern.maxfilesperproc`. Step down only on `EINVAL`.
        for candidate in [max, 65_536, 10_240] {
            if candidate <= current {
                break;
            }
            let next = Rlimit {
                current: Some(candidate),
                maximum: lim.maximum,
            };
            match setrlimit(Resource::Nofile, next) {
                Ok(()) => return,
                Err(rustix::io::Errno::INVAL) => continue,
                Err(error) => {
                    tracing::debug!(%error, target = candidate, "failed to raise RLIMIT_NOFILE");
                    return;
                }
            }
        }
    }
}

fn process_nofile_limit() -> Option<usize> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, getrlimit};
        getrlimit(Resource::Nofile)
            .current
            .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Process-wide proxy descriptor headroom shared across all TCP and UDP mappings.
///
/// Derived from `RLIMIT_NOFILE` minus the proven reservation for the runtime,
/// relay/cluster sockets, control `snapshot.json` writes, and bound proxy
/// listeners. Lock-free on the uncontended acquire/release path; notifies parked
/// `--dial` listeners only when waiters are registered.
pub(crate) struct FdBudget {
    limit: usize,
    active: AtomicUsize,
    waiters: AtomicUsize,
    release_epoch: AtomicU64,
    released: Notify,
}

pub(crate) struct FdGuard {
    budget: Arc<FdBudget>,
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::SeqCst);
        Self(waiters)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn process_open_fds() -> Result<usize> {
    #[cfg(target_os = "linux")]
    let path = "/proc/self/fd";
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let path = "/dev/fd";
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    {
        // Ignore the descriptor held by read_dir itself. A failed count
        // cannot safely be treated as an empty process.
        let entries = std::fs::read_dir(path)
            .and_then(|mut entries| entries.try_fold(0usize, |n, entry| entry.map(|_| n + 1)))
            .with_context(|| format!("count open process descriptors via {path}"))?;
        Ok(entries.saturating_sub(1))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        Ok(0)
    }
}

impl FdBudget {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            active: AtomicUsize::new(0),
            waiters: AtomicUsize::new(0),
            release_epoch: AtomicU64::new(0),
            released: Notify::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn release_epoch(&self) -> u64 {
        self.release_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<FdGuard> {
        self.active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                (active < self.limit).then_some(active + 1)
            })
            .ok()
            .map(|_| FdGuard {
                budget: self.clone(),
            })
    }

    /// Park without holding a slot while all proxy headroom is in use.
    pub(crate) async fn wait_available(self: &Arc<Self>) {
        if self.active.load(Ordering::Acquire) < self.limit {
            return;
        }
        loop {
            let notified = self.released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _waiter = WaiterGuard::enter(&self.waiters);
            if self.active.load(Ordering::SeqCst) < self.limit {
                return;
            }
            notified.await;
        }
    }

    /// Wait until a headroom slot is available and claim it atomically.
    pub(crate) async fn acquire(self: &Arc<Self>) -> FdGuard {
        if let Some(guard) = self.try_acquire() {
            return guard;
        }
        loop {
            let notified = self.released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _waiter = WaiterGuard::enter(&self.waiters);
            if let Some(guard) = self.try_acquire() {
                return guard;
            }
            notified.await;
        }
    }

    /// Wait for any worker to release a descriptor since `epoch`, bounded by
    /// `fallback` so external `EMFILE`/`ENOBUFS` pressure never spins a core.
    pub(crate) async fn wait_release_since(self: &Arc<Self>, epoch: u64, fallback: Duration) {
        let notified = self.released.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _waiter = WaiterGuard::enter(&self.waiters);
        if self.release_epoch.load(Ordering::SeqCst) != epoch {
            return;
        }
        let _ = tokio::time::timeout(fallback, notified).await;
    }
}

impl Drop for FdGuard {
    fn drop(&mut self) {
        self.budget.release_epoch.fetch_add(1, Ordering::SeqCst);
        self.budget.active.fetch_sub(1, Ordering::SeqCst);
        if self.budget.waiters.load(Ordering::SeqCst) > 0 {
            self.budget.released.notify_waiters();
        }
    }
}

pub(crate) fn socket_error(error: &io::Error) -> SocketError {
    match error.kind() {
        io::ErrorKind::ConnectionAborted => SocketError::Aborted,
        io::ErrorKind::Interrupted => SocketError::Interrupted,
        io::ErrorKind::ConnectionReset => SocketError::Reset,
        io::ErrorKind::WouldBlock => SocketError::WouldBlock,
        io::ErrorKind::ConnectionRefused => SocketError::Refused,
        io::ErrorKind::HostUnreachable => SocketError::HostUnreachable,
        io::ErrorKind::NetworkUnreachable => SocketError::NetworkUnreachable,
        _ => SocketError::Other,
    }
}

pub(crate) fn early_data_budget(config: &moq_relay::kixel::Config) -> usize {
    let default = kixel_net::stream::Limits::default().buffer;
    let resolved = |size: moq_relay::Size| {
        size.resolve()
            .ok()
            .flatten()
            .and_then(|bytes| usize::try_from(bytes).ok())
            .filter(|&bytes| bytes > 0)
            .unwrap_or(default)
    };
    default
        .min(resolved(config.client.buffer))
        .min(resolved(config.peer.buffer))
}

enum CopyError {
    Tcp(anyhow::Error),
    Tunnel(anyhow::Error),
}

impl CopyError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Tcp(error) | Self::Tunnel(error) => error,
        }
    }
}

const TCP_READ_CHUNK: usize = 64 * 1024;
const TCP_MIN_SLAB_TAIL: usize = 4 * 1024;
const MAX_IOVECS: usize = 8;

fn refresh_waiter<'a>(
    slot: &'a mut Option<kio::Waiter>,
    cx: &std::task::Context<'_>,
) -> &'a kio::Waiter {
    let reuse = slot
        .as_ref()
        .is_some_and(|waiter| cx.waker().will_wake(waiter.waker()));
    if !reuse {
        *slot = Some(kio::Waiter::new(cx.waker().clone()));
    }
    slot.as_ref().unwrap()
}

struct TcpToTunnel {
    slab: BytesMut,
    spare: BytesMut,
    pending: Bytes,
    finished: bool,
}

impl TcpToTunnel {
    fn new() -> Self {
        Self {
            slab: BytesMut::new(),
            spare: BytesMut::new(),
            pending: Bytes::new(),
            finished: false,
        }
    }

    /// Reclaim a unique slab to full `max` capacity when possible; otherwise
    /// pack sub-64 KiB reads into the remaining tail of `slab`/`spare` down to
    /// `TCP_MIN_SLAB_TAIL` so small segments under backpressure never pin a new
    /// 64 KiB allocation per read.
    fn ensure_slab(&mut self, max: usize) {
        let floor = max.min(TCP_MIN_SLAB_TAIL);
        if self.slab.capacity() >= max
            || self.slab.try_reclaim(max)
            || self.slab.capacity() >= floor
        {
            return;
        }
        if self.spare.capacity() >= max
            || self.spare.try_reclaim(max)
            || self.spare.capacity() >= floor
        {
            std::mem::swap(&mut self.slab, &mut self.spare);
            return;
        }
        std::mem::swap(&mut self.slab, &mut self.spare);
        self.slab.reserve(TCP_READ_CHUNK.max(max));
    }

    /// Poll local TCP input into `tunnel`, stopping once `budget` bytes have
    /// been read (when `Some`) so `kixel-net`'s `pipe::Replay` stays intact
    /// before `Answer::accepted` resolves. Any bytes read before cancellation
    /// remain in `self.pending` and are flushed on the next call.
    fn poll_pump(
        &mut self,
        cx: &mut std::task::Context<'_>,
        tcp: &TcpStream,
        tunnel: &mut kixel_net::stream::SendStream,
        waiter: &mut Option<kio::Waiter>,
        budget: &mut Option<usize>,
    ) -> Poll<std::result::Result<(), CopyError>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        loop {
            while self.pending.has_remaining() {
                match tunnel.poll_write_buf(refresh_waiter(waiter, cx), &mut self.pending) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(CopyError::Tunnel(anyhow::anyhow!(
                            "TCP tunnel write made no progress"
                        ))));
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(CopyError::Tunnel(anyhow::anyhow!(error))));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let max = match *budget {
                Some(0) => return Poll::Ready(Ok(())),
                Some(remaining) => remaining.min(TCP_READ_CHUNK),
                None => TCP_READ_CHUNK,
            };
            // Wait for TCP readability before reclaiming/allocating so idle
            // round boundaries let the consumer drop the in-flight chunk first.
            match tcp.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(CopyError::Tcp(
                        anyhow::Error::from(error).context("read TCP proxy input"),
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
            self.ensure_slab(max);
            let read_cap = self.slab.capacity().min(max);
            let mut limited = (&mut self.slab).limit(read_cap);
            match tcp.try_read_buf(&mut limited) {
                Ok(0) => {
                    tunnel
                        .finish()
                        .map_err(|error| CopyError::Tunnel(anyhow::anyhow!(error)))?;
                    self.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(size) => {
                    self.pending = self.slab.split().freeze();
                    if let Some(remaining) = budget {
                        *remaining -= size;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    return Poll::Ready(Err(CopyError::Tcp(
                        anyhow::Error::from(error).context("read TCP proxy input"),
                    )));
                }
            }
        }
    }

    async fn pump(
        &mut self,
        tcp: &TcpStream,
        tunnel: &mut kixel_net::stream::SendStream,
        waiter: &mut Option<kio::Waiter>,
        mut budget: Option<usize>,
    ) -> std::result::Result<(), CopyError> {
        std::future::poll_fn(|cx| self.poll_pump(cx, tcp, tunnel, waiter, &mut budget)).await
    }
}

struct TunnelToTcp {
    chunks: [Bytes; MAX_IOVECS],
    start: usize,
    end: usize,
    eof: bool,
}

impl TunnelToTcp {
    fn new() -> Self {
        Self {
            chunks: std::array::from_fn(|_| Bytes::new()),
            start: 0,
            end: 0,
            eof: false,
        }
    }

    fn poll_pump(
        &mut self,
        cx: &mut std::task::Context<'_>,
        tcp: &mut TcpStream,
        tunnel: &mut kixel_net::stream::RecvStream,
        waiter: &mut Option<kio::Waiter>,
        noop: &kio::Waiter,
    ) -> Poll<Result<()>> {
        loop {
            while self.end < MAX_IOVECS && !self.eof {
                let poll = if self.start == self.end {
                    tunnel
                        .get_mut()
                        .poll_read_chunk(refresh_waiter(waiter, cx), usize::MAX)
                } else {
                    // Speculative batching only. A blocked write parks on
                    // TCP. Draining the batch loops back with the live waiter.
                    tunnel.get_mut().poll_read_chunk(noop, usize::MAX)
                };
                match poll {
                    Poll::Ready(Ok(Some(chunk))) => {
                        if !chunk.is_empty() {
                            self.chunks[self.end] = chunk;
                            self.end += 1;
                        }
                    }
                    Poll::Ready(Ok(None)) => {
                        self.eof = true;
                        break;
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(anyhow::anyhow!(error)));
                    }
                    Poll::Pending => {
                        if self.start == self.end {
                            return Poll::Pending;
                        }
                        break;
                    }
                }
            }

            if self.start < self.end {
                let count = self.end - self.start;
                let written = if count == 1 {
                    match Pin::new(&mut *tcp).poll_write(cx, &self.chunks[self.start]) {
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(error).context("write TCP proxy output"));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                } else {
                    let mut slices = [IoSlice::new(&[]); MAX_IOVECS];
                    for (slot, chunk) in slices.iter_mut().zip(&self.chunks[self.start..self.end]) {
                        *slot = IoSlice::new(chunk);
                    }
                    match Pin::new(&mut *tcp).poll_write_vectored(cx, &slices[..count]) {
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(error).context("write TCP proxy output"));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                };
                if written == 0 {
                    return Poll::Ready(Err(anyhow::anyhow!(
                        "write TCP proxy output made no progress"
                    )));
                }
                let mut remaining = written;
                while remaining > 0 && self.start < self.end {
                    let len = self.chunks[self.start].len();
                    if remaining >= len {
                        remaining -= len;
                        self.chunks[self.start] = Bytes::new();
                        self.start += 1;
                    } else {
                        self.chunks[self.start].advance(remaining);
                        remaining = 0;
                    }
                }
                if self.start == self.end {
                    self.start = 0;
                    self.end = 0;
                }
                continue;
            }

            debug_assert!(self.eof);
            return match Pin::new(&mut *tcp).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => {
                    Poll::Ready(Err(error).context("half-close TCP proxy output"))
                }
                Poll::Pending => Poll::Pending,
            };
        }
    }
}

// Cancellation can drop a worker before its first poll or during either
// copy. Only EOF in both directions makes an ordinary close unambiguous.
pub(crate) struct ProxyTcp {
    stream: TcpStream,
    tcp_eof: bool,
    tunnel_eof: bool,
}

impl ProxyTcp {
    pub(crate) fn new(stream: TcpStream) -> io::Result<Self> {
        let tcp = Self {
            stream,
            tcp_eof: false,
            tunnel_eof: false,
        };
        tcp.stream.set_nodelay(true)?;
        Ok(tcp)
    }
}

impl Drop for ProxyTcp {
    fn drop(&mut self) {
        if kixel_proxy::needs_zero_linger_rst(self.tcp_eof, self.tunnel_eof)
            && let Err(error) = self.stream.set_zero_linger()
        {
            tracing::warn!(%error, "failed to reset TCP proxy connection");
        }
    }
}

pub(crate) async fn bridge_tcp_tunnel(
    mut tcp: ProxyTcp,
    send: kixel_net::stream::SendStream,
    recv: kixel_net::stream::RecvStream,
) {
    bridge_tcp_tunnel_with(&mut tcp, TcpToTunnel::new(), None, send, recv).await;
}

async fn bridge_tcp_tunnel_with(
    tcp: &mut ProxyTcp,
    mut copier: TcpToTunnel,
    mut waiter: Option<kio::Waiter>,
    mut send: kixel_net::stream::SendStream,
    mut recv: kixel_net::stream::RecvStream,
) {
    let mut out = TunnelToTcp::new();
    let noop = kio::Waiter::noop();
    let mut no_budget = None;
    let mut tcp_first = true;
    let result = std::future::poll_fn(|cx| {
        // Either pump can spend the entire Tokio I/O budget. Alternate
        // which half goes first on each poll, as try_join! does.
        let order = [tcp_first, !tcp_first];
        tcp_first = !tcp_first;
        for read_tcp in order {
            if read_tcp && !tcp.tcp_eof {
                match copier.poll_pump(cx, &tcp.stream, &mut send, &mut waiter, &mut no_budget) {
                    Poll::Ready(Ok(())) => tcp.tcp_eof = true,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into_anyhow())),
                    Poll::Pending => {}
                }
            } else if !read_tcp && !tcp.tunnel_eof {
                match out.poll_pump(cx, &mut tcp.stream, &mut recv, &mut waiter, &noop) {
                    Poll::Ready(Ok(())) => tcp.tunnel_eof = true,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
        }
        if tcp.tcp_eof && tcp.tunnel_eof {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await;
    if let Err(error) = result {
        tracing::debug!(%error, "TCP proxy stopped");
    }
}

pub(crate) struct ExposeRuntime {
    pub(crate) acceptor: kixel_net::stream::Acceptor,
    pub(crate) target: String,
}

pub(crate) fn prepare_expose(
    mapping: ExposeMapping,
    tunnels: moq_relay::kixel::Tunnels,
) -> Result<ExposeRuntime> {
    let acceptor = tunnels
        .accept(kixel_net::stream::Claim::new(mapping.path))
        .context("claim exposed TCP path")?;
    Ok(ExposeRuntime {
        acceptor,
        target: mapping.target,
    })
}

async fn connect_tcp(target: &str) -> io::Result<ProxyTcp> {
    ProxyTcp::new(TcpStream::connect(target).await?)
}

async fn expose_tcp(
    incoming: kixel_net::stream::Incoming,
    connect: impl Future<Output = io::Result<ProxyTcp>>,
) {
    let tcp = match tokio::time::timeout(target_timeout(), connect).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(error)) => {
            let code = match kixel_proxy::connect_error(resource_exhausted(&error)) {
                ConnectRefuse::NoCapacity => RefuseCode::NO_CAPACITY,
                ConnectRefuse::Refused => RefuseCode::REFUSED,
            };
            tracing::warn!(%error, path = %incoming.path(), "TCP target setup failed");
            incoming.refuse(code);
            return;
        }
        Err(_) => {
            tracing::warn!(path = %incoming.path(), "TCP target setup timed out");
            incoming.refuse(RefuseCode::REFUSED);
            return;
        }
    };
    let (send, recv) = incoming.accept();
    bridge_tcp_tunnel(tcp, send, recv).await;
}

pub(crate) async fn run_expose(
    runtime: ExposeRuntime,
    budget: Arc<FdBudget>,
    workers: &mut Workers,
) -> Result<()> {
    let ExposeRuntime { acceptor, target } = runtime;
    loop {
        tokio::task::consume_budget().await;
        let incoming = acceptor.accept().await;
        if incoming.path() != incoming.prefix() {
            incoming.refuse(RefuseCode::UNROUTABLE);
            continue;
        }
        if !kixel_proxy::supports_tcp(incoming.protocol().as_bytes()) {
            incoming.refuse(RefuseCode::UNSUPPORTED_PROTOCOL);
            continue;
        }
        let Some(permit) = budget.try_acquire() else {
            incoming.refuse(RefuseCode::NO_CAPACITY);
            continue;
        };
        let target = target.clone();
        workers.spawn(async move {
            let _permit = permit;
            expose_tcp(incoming, connect_tcp(&target)).await;
        });
    }
}

pub(crate) struct DialRuntime {
    pub(crate) listener: tokio::net::TcpListener,
    pub(crate) path: moq_net::Path,
}

pub(crate) async fn prepare_dial(mapping: DialMapping) -> Result<DialRuntime> {
    let bind = mapping.bind;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind dial listener {bind}"))?;
    Ok(DialRuntime {
        listener,
        path: mapping.path,
    })
}

fn resource_exhausted(error: &io::Error) -> bool {
    #[cfg(unix)]
    return matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    );
    #[cfg(windows)]
    return matches!(
        error.raw_os_error(),
        Some(windows_sys::Win32::Networking::WinSock::WSAEMFILE)
    );
    #[cfg(not(any(unix, windows)))]
    return error.kind() == io::ErrorKind::OutOfMemory;
}

async fn dial_tcp(
    mut tcp: ProxyTcp,
    tunnels: moq_relay::kixel::Tunnels,
    path: moq_net::Path,
    early_budget: usize,
) {
    let dial = kixel_net::stream::Dial::new(path).with_protocol("tcp");
    let dialed = match tokio::time::timeout(dial_timeout(), tunnels.dial(dial, None)).await {
        Ok(Ok(dialed)) => dialed,
        Ok(Err(error)) => {
            tracing::warn!(%error, "failed to open TCP tunnel");
            return;
        }
        Err(_) => {
            tracing::warn!("TCP tunnel dial timed out");
            return;
        }
    };
    let kixel_net::stream::Dialed {
        mut send,
        mut answer,
        ..
    } = dialed;
    let mut copier = TcpToTunnel::new();
    let mut waiter = None;
    let mut early_error = None;
    let accepted = {
        let mut accept = std::pin::pin!(tokio::time::timeout(dial_timeout(), answer.accepted()));
        let mut early =
            std::pin::pin!(copier.pump(&tcp.stream, &mut send, &mut waiter, Some(early_budget)));
        let mut early_done = false;
        loop {
            if early_done {
                break accept.await;
            }
            tokio::select! {
                biased;
                result = &mut accept => break result,
                result = &mut early => {
                    early_done = true;
                    match result {
                        Ok(()) => {}
                        Err(CopyError::Tcp(error)) => {
                            tracing::debug!(%error, "TCP proxy stopped before tunnel accepted");
                            return;
                        }
                        Err(CopyError::Tunnel(error)) => {
                            early_error = Some(error);
                        }
                    }
                }
            }
        }
    };
    let recv = match accepted {
        Ok(Ok(recv)) => recv,
        Ok(Err(error)) => {
            tracing::warn!(%error, "failed to open TCP tunnel");
            return;
        }
        Err(_) => {
            tracing::warn!("TCP tunnel answer timed out");
            return;
        }
    };
    if let Some(error) = early_error {
        tracing::debug!(%error, "TCP proxy stopped");
        return;
    }
    bridge_tcp_tunnel_with(&mut tcp, copier, waiter, send, recv).await;
}

async fn run_dial(
    runtime: DialRuntime,
    tunnels: moq_relay::kixel::Tunnels,
    early_budget: usize,
    budget: Arc<FdBudget>,
    workers: &mut Workers,
) -> Result<()> {
    let DialRuntime { listener, path } = runtime;
    let mut exhausted_logged = false;
    loop {
        // Pause accept() whenever the shared FD headroom is full so local
        // bursts never consume descriptors reserved for control and relay I/O.
        budget.wait_available().await;
        let release_epoch = budget.release_epoch();
        let (tcp, _) = match listener.accept().await {
            Ok(connection) => {
                exhausted_logged = false;
                connection
            }
            Err(error) => {
                match kixel_proxy::accept_error(socket_error(&error), resource_exhausted(&error)) {
                    AcceptAction::Transient => {
                        tracing::warn!(%error, "transient local dial accept error");
                        continue;
                    }
                    AcceptAction::ResourceExhausted(ms) => {
                        if !exhausted_logged {
                            tracing::warn!(%error, "local dial accept exhausted resources");
                            exhausted_logged = true;
                        }
                        budget
                            .wait_release_since(release_epoch, Duration::from_millis(ms))
                            .await;
                        continue;
                    }
                    AcceptAction::Fatal => return Err(error).context("accept local dial"),
                }
            }
        };
        let tcp = match ProxyTcp::new(tcp) {
            Ok(tcp) => tcp,
            Err(error) => {
                tracing::warn!(%error, "failed to configure local TCP connection");
                continue;
            }
        };
        let permit = budget.acquire().await;
        let tunnels = tunnels.clone();
        let path = path.clone();
        workers.spawn(async move {
            let _permit = permit;
            dial_tcp(tcp, tunnels, path, early_budget).await;
        });
    }
}

// A listener owns all its workers. Reap completions as new work arrives so
// neither task handles nor shared UDP sockets outlive their mapping.
#[derive(Default)]
pub(crate) struct Workers(JoinSet<()>);

impl Workers {
    pub(crate) fn spawn(&mut self, work: impl Future<Output = ()> + Send + 'static) {
        while let Some(result) = self.0.try_join_next() {
            if let Err(error) = result {
                tracing::error!(%error, "proxy worker failed");
            }
        }
        self.0.spawn(work);
    }
}

pub(crate) async fn serve(
    mut shutdown: shutdown::Observer,
    listen: impl AsyncFnOnce(&mut Workers) -> Result<()>,
) -> Result<()> {
    let mut workers = Workers::default();
    let result = tokio::select! {
        biased;
        () = shutdown.started() => Ok(()),
        result = listen(&mut workers) => result,
    };
    // Dropping a pending kixel-net Incoming refuses it. Join cancellation
    // before returning so all the cloned UDP listener handles are gone.
    workers.0.shutdown().await;
    result
}

#[derive(Default)]
pub struct Proxies {
    #[cfg(test)]
    pub(crate) udp_sessions: Vec<crate::udp::Sessions>,
    pub(crate) tasks: JoinSet<Result<()>>,
    pub bound: Vec<std::net::SocketAddr>,
}

pub(crate) async fn spawn_proxies(
    proxy: &ProxyConfig,
    relay: &moq_relay::Relay,
) -> Result<Proxies> {
    if proxy.expose.is_empty() && proxy.dial.is_empty() {
        return Ok(Proxies::default());
    }
    // Each control generation calls this after loading its own relay. Its
    // cluster QUIC dials reuse the already bound listener sockets.
    let budget = proxy.fd_budget(process_nofile_limit(), process_open_fds()?)?;
    proxy
        .spawn_with_budget(
            relay.cluster(),
            &relay.config().kixel,
            relay.shutdown(),
            budget,
        )
        .await
}

impl ProxyConfig {
    fn fd_budget(&self, nofile: Option<usize>, open: usize) -> Result<Arc<FdBudget>> {
        let Some(nofile) = nofile else {
            return Ok(FdBudget::new(usize::MAX));
        };
        // Listeners are bound after this count. Each TCP listener may also
        // hold one accepted connection while racing for the last worker slot.
        let fixed = open.saturating_add(self.dial.len());
        let accepting = self
            .dial
            .iter()
            .filter(|m| m.protocol == ProxyProtocol::Tcp)
            .count();
        let limit = kixel_proxy::fd_headroom(nofile, fixed, accepting);
        // UDP dial flows share their listener and need no worker socket.
        if limit == 0 && (accepting > 0 || !self.expose.is_empty()) {
            let needed = kixel_proxy::reserved_fds(nofile, fixed, accepting).saturating_add(1);
            anyhow::bail!(
                "RLIMIT_NOFILE={nofile} leaves no proxy worker descriptors, need at least {needed} \
                 for {open} open descriptors, {} listeners, {accepting} pending accepts, \
                 the relay/control reserve and one worker",
                self.dial.len()
            );
        }
        Ok(FdBudget::new(limit))
    }

    /// Start both sides on an embedded relay and report the actual dial addresses.
    /// `config` is the tunnel configuration the cluster was built with.
    /// The host must account for its other descriptors within the process
    /// reserve. Only the standalone node counts live relay descriptors.
    pub async fn spawn(
        &self,
        cluster: &moq_relay::cluster::Cluster,
        config: &moq_relay::kixel::Config,
        shutdown: &shutdown::Observer,
    ) -> Result<Proxies> {
        let budget = self.fd_budget(process_nofile_limit(), 0)?;
        self.spawn_with_budget(cluster, config, shutdown, budget)
            .await
    }

    async fn spawn_with_budget(
        &self,
        cluster: &moq_relay::cluster::Cluster,
        config: &moq_relay::kixel::Config,
        shutdown: &shutdown::Observer,
        budget: Arc<FdBudget>,
    ) -> Result<Proxies> {
        let mut proxies = Proxies::default();
        if self.expose.is_empty() && self.dial.is_empty() {
            return Ok(proxies);
        }
        let kixel = cluster.kixel().context("kixel proxies are not enabled")?;
        for mapping in self.expose.clone() {
            let shutdown = shutdown.clone();
            let budget = budget.clone();
            if mapping.protocol == ProxyProtocol::Udp {
                crate::udp::spawn_expose(mapping, kixel.flows(), budget, shutdown, &mut proxies)?;
            } else {
                let runtime = prepare_expose(mapping, kixel.tunnels())?;
                proxies.tasks.spawn(serve(shutdown, async move |workers| {
                    run_expose(runtime, budget, workers).await
                }));
            }
        }
        for mapping in self.dial.clone() {
            let shutdown = shutdown.clone();
            if mapping.protocol == ProxyProtocol::Udp {
                crate::udp::spawn_dial(mapping, kixel.flows(), shutdown, &mut proxies).await?;
            } else {
                let runtime = prepare_dial(mapping).await?;
                proxies.bound.push(runtime.listener.local_addr()?);
                let tunnels = kixel.tunnels();
                let early_budget = early_data_budget(config);
                let budget = budget.clone();
                proxies.tasks.spawn(serve(shutdown, async move |workers| {
                    run_dial(runtime, tunnels, early_budget, budget, workers).await
                }));
            }
        }
        Ok(proxies)
    }
}

#[cfg(test)]
mod test;
