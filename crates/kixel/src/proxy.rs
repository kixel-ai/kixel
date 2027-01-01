//! TCP proxying over kixel-net tunnels.

use anyhow::{Context, Result, ensure};
use kixel_net::stream::RefuseCode;
use moq_net::transport::poll::{RecvStream as _, SendStream as _};
use moq_relay::shutdown;
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::{net::TcpStream, task::JoinSet};

#[derive(Clone, Debug)]
pub(crate) struct ExposeMapping {
    pub(crate) path: String,
    pub(crate) target: String,
}

#[derive(Clone, Debug)]
pub(crate) struct DialMapping {
    pub(crate) path: String,
    pub(crate) bind: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ProxyConfig {
    pub(crate) expose: Vec<ExposeMapping>,
    pub(crate) dial: Vec<DialMapping>,
    pub(crate) allow_non_loopback: bool,
}

pub(crate) const PROXY_MAX_CONNECTIONS: usize = 128;
pub(crate) const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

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
    complete: bool,
}

impl ProxyTcp {
    pub(crate) fn new(stream: TcpStream) -> io::Result<Self> {
        let tcp = Self {
            stream,
            complete: false,
        };
        tcp.stream.set_nodelay(true)?;
        Ok(tcp)
    }
}

impl Drop for ProxyTcp {
    fn drop(&mut self) {
        if !self.complete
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
        proxy_tcp_to_tunnel(read, send),
        proxy_tunnel_to_tcp(recv, write),
    );
    match result {
        Ok(_) => tcp.complete = true,
        Err(error) => tracing::debug!(%error, "TCP proxy stopped"),
    }
}

pub(crate) struct ExposeRuntime {
    pub(crate) acceptor: kixel_net::stream::Acceptor,
    pub(crate) target: String,
    pub(crate) permits: Arc<tokio::sync::Semaphore>,
}

pub(crate) fn prepare_expose(
    mapping: ExposeMapping,
    tunnels: moq_relay::kixel::Tunnels,
) -> Result<ExposeRuntime> {
    ensure!(!mapping.target.is_empty(), "expose target cannot be empty");
    let path = moq_net::Path::new(&mapping.path).context("invalid expose path")?;
    let acceptor = tunnels
        .accept(kixel_net::stream::Claim::new(path))
        .context("claim exposed TCP path")?;
    Ok(ExposeRuntime {
        acceptor,
        target: mapping.target,
        permits: Arc::new(tokio::sync::Semaphore::new(PROXY_MAX_CONNECTIONS)),
    })
}

// Leave half of the dialer's answer budget for the refusal to travel back.
pub(crate) const TARGET_TIMEOUT: Duration = Duration::from_secs(PROXY_DIAL_TIMEOUT.as_secs() / 2);

async fn connect_tcp(target: &str) -> io::Result<ProxyTcp> {
    ProxyTcp::new(TcpStream::connect(target).await?)
}

async fn expose_tcp(
    incoming: kixel_net::stream::Incoming,
    connect: impl Future<Output = io::Result<ProxyTcp>>,
) {
    let tcp = match tokio::time::timeout(TARGET_TIMEOUT, connect).await {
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
    let ExposeRuntime {
        acceptor,
        target,
        permits,
    } = runtime;
    loop {
        tokio::task::consume_budget().await;
        let incoming = acceptor.accept().await;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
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
    pub(crate) permits: Arc<tokio::sync::Semaphore>,
}

pub(crate) async fn prepare_dial(mapping: DialMapping) -> Result<DialRuntime> {
    let bind: std::net::SocketAddr = mapping
        .bind
        .parse()
        .with_context(|| format!("invalid dial bind address {:?}", mapping.bind))?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind dial listener {bind}"))?;
    let path = moq_net::Path::new(&mapping.path).context("invalid dial path")?;
    Ok(DialRuntime {
        listener,
        path,
        permits: Arc::new(tokio::sync::Semaphore::new(PROXY_MAX_CONNECTIONS)),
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
        PROXY_DIAL_TIMEOUT,
        tunnels.dial(kixel_net::stream::Dial::new(path), None),
    )
    .await
    .context("TCP tunnel dial timed out")??;
    let recv = tokio::time::timeout(PROXY_DIAL_TIMEOUT, dialed.answer.accepted())
        .await
        .context("TCP tunnel answer timed out")??;
    Ok((dialed.send, recv))
}

async fn run_dial(
    runtime: DialRuntime,
    tunnels: moq_relay::kixel::Tunnels,
    workers: &mut Workers,
) -> Result<()> {
    let DialRuntime {
        listener,
        path,
        permits,
    } = runtime;
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                tracing::warn!(%error, "transient local dial accept error");
                continue;
            }
            Err(error) if resource_exhausted(&error) => {
                tracing::warn!(%error, "local dial accept exhausted resources");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => return Err(error).context("accept local dial"),
        };
        let tcp = match ProxyTcp::new(tcp) {
            Ok(tcp) => tcp,
            Err(error) => {
                tracing::warn!(%error, "failed to configure local TCP connection");
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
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
pub(crate) struct Proxies {
    pub(crate) tasks: JoinSet<Result<()>>,
    #[cfg(test)]
    pub(crate) bound: Vec<std::net::SocketAddr>,
}

pub(crate) async fn spawn_proxies(
    proxy: &ProxyConfig,
    relay: &moq_relay::Relay,
) -> Result<Proxies> {
    let mut proxies = Proxies::default();
    if proxy.expose.is_empty() && proxy.dial.is_empty() {
        return Ok(proxies);
    }
    let kixel = relay
        .cluster()
        .kixel()
        .context("kixel proxies are not enabled")?;
    for mapping in proxy.expose.clone() {
        let shutdown = relay.shutdown().clone();
        if crate::udp::is_udp(None, &mapping.target)? {
            crate::udp::spawn_expose(mapping, kixel.flows(), shutdown, &mut proxies)?;
        } else {
            let runtime = prepare_expose(mapping, kixel.tunnels())?;
            proxies.tasks.spawn(serve(shutdown, async move |workers| {
                run_expose(runtime, workers).await
            }));
        }
    }
    for mapping in proxy.dial.clone() {
        let shutdown = relay.shutdown().clone();
        if crate::udp::is_udp(None, &mapping.bind)? {
            crate::udp::spawn_dial(mapping, kixel.flows(), shutdown, &mut proxies).await?;
        } else {
            let runtime = prepare_dial(mapping).await?;
            #[cfg(test)]
            proxies.bound.push(runtime.listener.local_addr()?);
            let tunnels = kixel.tunnels();
            proxies.tasks.spawn(serve(shutdown, async move |workers| {
                run_dial(runtime, tunnels, workers).await
            }));
        }
    }
    Ok(proxies)
}

#[cfg(test)]
mod test;
