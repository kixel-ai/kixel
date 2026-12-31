//! TCP proxying over kixel-net tunnels.

use anyhow::{Context, Result, ensure};
use moq_net::transport::poll::{RecvStream as _, SendStream as _};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

pub(crate) async fn bridge_tcp_tunnel(
    mut tcp: tokio::net::TcpStream,
    send: kixel_net::stream::SendStream,
    recv: kixel_net::stream::RecvStream,
) {
    let (read, write) = tcp.split();
    let result = tokio::try_join!(
        proxy_tcp_to_tunnel(read, send),
        proxy_tunnel_to_tcp(recv, write),
    );
    if let Err(error) = result {
        tracing::debug!(%error, "TCP proxy stopped");
        let _ = tcp.set_zero_linger();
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

pub(crate) async fn run_expose(runtime: ExposeRuntime) {
    let ExposeRuntime {
        acceptor,
        target,
        permits,
    } = runtime;
    loop {
        let incoming = acceptor.accept().await;
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                incoming.refuse(kixel_net::stream::RefuseCode::NO_CAPACITY);
                continue;
            }
        };
        let target = target.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (send, recv) = incoming.accept();
            let tcp = match tokio::time::timeout(
                PROXY_DIAL_TIMEOUT,
                tokio::net::TcpStream::connect(&target),
            )
            .await
            {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(error)) => {
                    tracing::warn!(%error, %target, "exposed TCP target refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!(%target, "exposed TCP target dial timed out");
                    return;
                }
            };
            bridge_tcp_tunnel(tcp, send, recv).await;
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

pub(crate) async fn run_dial(
    runtime: DialRuntime,
    tunnels: moq_relay::kixel::Tunnels,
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
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                ) =>
            {
                tracing::warn!(%error, "transient local dial accept error");
                continue;
            }
            Err(error) if matches!(error.raw_os_error(), Some(23 | 24)) => {
                tracing::warn!(%error, "local dial accept hit file descriptor limit");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => return Err(error).context("accept local dial"),
        };
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!("local dial connection limit reached");
                drop(tcp);
                continue;
            }
        };
        let tunnels = tunnels.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let dial = kixel_net::stream::Dial::new(path);
            let dialed =
                match tokio::time::timeout(PROXY_DIAL_TIMEOUT, tunnels.dial(dial, None)).await {
                    Ok(Ok(dialed)) => dialed,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "TCP tunnel was refused");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("TCP tunnel dial timed out");
                        return;
                    }
                };
            let mut answer = dialed.answer;
            let recv = match tokio::time::timeout(PROXY_DIAL_TIMEOUT, answer.accepted()).await {
                Ok(Ok(recv)) => recv,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "TCP tunnel answer was refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!("TCP tunnel answer timed out");
                    return;
                }
            };
            bridge_tcp_tunnel(tcp, dialed.send, recv).await;
        });
    }
}

pub(crate) async fn spawn_proxies(proxy: &ProxyConfig, relay: &moq_relay::Relay) -> Result<()> {
    if proxy.expose.is_empty() && proxy.dial.is_empty() {
        return Ok(());
    }
    let tunnels = relay
        .cluster()
        .kixel()
        .context("kixel tunnels are not enabled")?
        .tunnels();
    let flows = relay
        .cluster()
        .kixel()
        .context("kixel flows are not enabled")?
        .flows();
    for mapping in proxy.expose.clone() {
        if crate::udp::is_udp(None, &mapping.target)? {
            crate::udp::spawn_expose(mapping, flows.clone())?;
        } else {
            let runtime = prepare_expose(mapping, tunnels.clone())?;
            tokio::spawn(async move { run_expose(runtime).await });
        }
    }
    for mapping in proxy.dial.clone() {
        if crate::udp::is_udp(None, &mapping.bind)? {
            crate::udp::spawn_dial(mapping, flows.clone()).await?;
        } else {
            let runtime = prepare_dial(mapping).await?;
            let tunnels = tunnels.clone();
            tokio::spawn(async move {
                if let Err(error) = run_dial(runtime, tunnels).await {
                    tracing::error!(%error, "TCP dial listener stopped");
                }
            });
        }
    }
    Ok(())
}
