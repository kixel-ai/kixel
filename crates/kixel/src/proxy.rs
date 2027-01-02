//! TCP proxying over kixel-net tunnels.

use anyhow::{Context, Result, ensure};
use kixel_net::stream::RefuseCode;
use kixel_proxy::{AcceptAction, Permits, SocketError};
use moq_net::transport::poll::{RecvStream as _, SendStream as _};
use moq_relay::shutdown;
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::{net::TcpStream, task::JoinSet};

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
pub(crate) const PROXY_MAX_CONNECTIONS: usize = 128;
#[cfg(test)]
pub(crate) const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn dial_timeout() -> Duration {
    Duration::from_secs(kixel_proxy::timeouts().dial)
}

pub(crate) fn target_timeout() -> Duration {
    Duration::from_secs(kixel_proxy::timeouts().target)
}

// A mapping owns the pool. The only other references are non-cloneable
// guards moved into workers before spawn, even if cancelled before first poll.
pub(crate) struct Pool(Arc<Mutex<Permits>>);
pub(crate) struct Permit(Arc<Mutex<Permits>>);

impl Pool {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Permits::new())))
    }

    pub(crate) fn acquire(&self) -> Option<Permit> {
        self.0
            .lock()
            .unwrap()
            .acquire()
            .then(|| Permit(self.0.clone()))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.lock().unwrap().release();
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

pub(crate) async fn proxy_tcp_to_tunnel(
    mut tcp: tokio::net::tcp::ReadHalf<'_>,
    mut tunnel: kixel_net::stream::SendStream,
) -> Result<()> {
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        let size = tcp
            .read(&mut buffer)
            .await
            .context("read TCP proxy input")?;
        if size == 0 {
            tunnel.finish().map_err(|error| anyhow::anyhow!(error))?;
            return Ok(());
        }
        let mut offset = 0;
        while offset < size {
            let written = tunnel
                .write(&buffer[offset..size])
                .await
                .map_err(|error| anyhow::anyhow!(error))?;
            ensure!(written != 0, "TCP tunnel write made no progress");
            offset += written;
        }
    }
}

pub(crate) async fn proxy_tunnel_to_tcp(
    mut tunnel: kixel_net::stream::RecvStream,
    mut tcp: tokio::net::tcp::WriteHalf<'_>,
) -> Result<()> {
    while let Some(bytes) = tunnel
        .read_chunk(16 * 1024)
        .await
        .map_err(|error| anyhow::anyhow!(error))?
    {
        tcp.write_all(&bytes)
            .await
            .context("write TCP proxy output")?;
    }
    tcp.shutdown()
        .await
        .context("half-close TCP proxy output")?;
    Ok(())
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
    let (read, write) = tcp.stream.split();
    let result = tokio::try_join!(
        async {
            proxy_tcp_to_tunnel(read, send).await?;
            tcp.tcp_eof = true;
            Ok::<_, anyhow::Error>(())
        },
        async {
            proxy_tunnel_to_tcp(recv, write).await?;
            tcp.tunnel_eof = true;
            Ok(())
        },
    );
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
            tracing::warn!(%error, path = %incoming.path(), "TCP target setup failed");
            incoming.refuse(RefuseCode::REFUSED);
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

pub(crate) async fn run_expose(runtime: ExposeRuntime, workers: &mut Workers) -> Result<()> {
    let ExposeRuntime { acceptor, target } = runtime;
    let permits = Pool::new();
    loop {
        tokio::task::consume_budget().await;
        let incoming = acceptor.accept().await;
        let Some(permit) = permits.acquire() else {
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

async fn open_tunnel(
    tunnels: moq_relay::kixel::Tunnels,
    path: moq_net::Path,
) -> Result<(kixel_net::stream::SendStream, kixel_net::stream::RecvStream)> {
    let mut dialed = tokio::time::timeout(
        dial_timeout(),
        tunnels.dial(kixel_net::stream::Dial::new(path), None),
    )
    .await
    .context("TCP tunnel dial timed out")??;
    let recv = tokio::time::timeout(dial_timeout(), dialed.answer.accepted())
        .await
        .context("TCP tunnel answer timed out")??;
    Ok((dialed.send, recv))
}

async fn run_dial(
    runtime: DialRuntime,
    tunnels: moq_relay::kixel::Tunnels,
    workers: &mut Workers,
) -> Result<()> {
    let DialRuntime { listener, path } = runtime;
    let permits = Pool::new();
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                match kixel_proxy::accept_error(socket_error(&error), resource_exhausted(&error)) {
                    AcceptAction::Transient => {
                        tracing::warn!(%error, "transient local dial accept error");
                        continue;
                    }
                    AcceptAction::ResourceExhausted(ms) => {
                        tracing::warn!(%error, "local dial accept exhausted resources");
                        tokio::time::sleep(Duration::from_millis(ms)).await;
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
        let Some(permit) = permits.acquire() else {
            tracing::warn!("local dial connection limit reached");
            continue;
        };
        let tunnels = tunnels.clone();
        let path = path.clone();
        workers.spawn(async move {
            let _permit = permit;
            match open_tunnel(tunnels, path).await {
                Ok((send, recv)) => bridge_tcp_tunnel(tcp, send, recv).await,
                Err(error) => {
                    tracing::warn!(%error, "failed to open TCP tunnel");
                }
            }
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
    pub(crate) tasks: JoinSet<Result<()>>,
    pub bound: Vec<std::net::SocketAddr>,
}

pub(crate) async fn spawn_proxies(
    proxy: &ProxyConfig,
    relay: &moq_relay::Relay,
) -> Result<Proxies> {
    proxy.spawn(relay.cluster(), relay.shutdown()).await
}

impl ProxyConfig {
    /// Start both sides on an embedded relay and report the actual dial addresses.
    pub async fn spawn(
        &self,
        cluster: &moq_relay::cluster::Cluster,
        shutdown: &shutdown::Observer,
    ) -> Result<Proxies> {
        let mut proxies = Proxies::default();
        if self.expose.is_empty() && self.dial.is_empty() {
            return Ok(proxies);
        }
        let kixel = cluster.kixel().context("kixel proxies are not enabled")?;
        for mapping in self.expose.clone() {
            let shutdown = shutdown.clone();
            if mapping.protocol == ProxyProtocol::Udp {
                crate::udp::spawn_expose(mapping, kixel.flows(), shutdown, &mut proxies)?;
            } else {
                let runtime = prepare_expose(mapping, kixel.tunnels())?;
                proxies.tasks.spawn(serve(shutdown, async move |workers| {
                    run_expose(runtime, workers).await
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
                proxies.tasks.spawn(serve(shutdown, async move |workers| {
                    run_dial(runtime, tunnels, workers).await
                }));
            }
        }
        Ok(proxies)
    }
}

#[cfg(test)]
mod test;
