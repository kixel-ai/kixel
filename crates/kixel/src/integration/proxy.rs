//! `1:1` TCP and UDP proxying between nodes.

use std::{io::ErrorKind, net::SocketAddr, time::Duration};

use kixel_net::{
    Path as KixelPath, stream,
    transport::poll::{RecvStream as _, SendStream as _},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Fixture, RunningNode, TEST_TIMEOUT, start_node, stop_node, within};
use crate::test::{UdpWarnings, resolve};
use crate::{CertificateHash, Endpoint, PrefixInput};

fn expose(path: &str, target: String) -> crate::config::ExposeMappingFile {
    crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target,
    }
}

/// Dial `path` from a free local port, over TCP or with a `udp://` scheme.
fn dial(path: &str, scheme: &str) -> crate::config::DialMappingFile {
    crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: format!("{scheme}127.0.0.1:0"),
    }
}

/// Admit the node `name`, which may tunnel at the prefixes of `scope` only.
fn inbound(fixture: &Fixture, name: &str, scope: PrefixInput) -> Endpoint {
    Endpoint {
        id: Some(name.into()),
        cert_hashes: vec![CertificateHash::Text(fixture.identity(name).hash.clone())],
        dial: scope.clone(),
        accept: scope,
        ..Default::default()
    }
}

/// Connect to the running node `name`, tunneling at the prefixes of `scope`.
fn outbound(fixture: &Fixture, name: &str, node: &RunningNode, scope: PrefixInput) -> Endpoint {
    Endpoint {
        url: Some(format!("moql://localhost:{}/", node.cluster.port())),
        cert_hashes: vec![CertificateHash::Text(fixture.identity(name).hash.clone())],
        dial: scope.clone(),
        accept: scope,
        ..Default::default()
    }
}

/// Expose `target` at `path` on one node and dial it on another, where each node
/// from the dialing one connects to the next through `hops`. Returned in order
/// from the exposing node to the dialing one.
async fn start_chain(
    fixture: &Fixture,
    path: &str,
    scheme: &str,
    target: SocketAddr,
    hops: &[&str],
) -> Vec<RunningNode> {
    let names = [&["local"], hops, &["edge"]].concat();
    let mut nodes: Vec<RunningNode> = Vec::new();
    for (at, name) in names.iter().enumerate() {
        let mut cli = fixture.cli(name);
        if hops.contains(name) {
            cli.kixel = Some(true);
        }
        let scope = PrefixInput::One(path.into());
        match nodes.last() {
            Some(node) => {
                let scope = scope.clone();
                cli.peers
                    .push(outbound(fixture, names[at - 1], node, scope));
            }
            None => cli.expose.push(expose(path, format!("{scheme}{target}"))),
        }
        match names.get(at + 1) {
            Some(dialer) => cli.peers.push(inbound(fixture, dialer, scope)),
            None => cli.dial.push(dial(path, scheme)),
        }
        nodes.push(start_node(resolve(cli)).await);
    }
    nodes
}

/// Start an exposing node that lets the dialing one tunnel only at `ready` and
/// [`MARKER`], though both of them map `path` and the dialing one allows it.
async fn start_without_inbound_scope(
    fixture: &Fixture,
    path: &str,
    ready: &str,
    scheme: &str,
    target: SocketAddr,
) -> (RunningNode, RunningNode) {
    let mut local = fixture.cli("local");
    for path in [path, ready] {
        local.expose.push(expose(path, format!("{scheme}{target}")));
    }
    let scope = PrefixInput::Many(vec![ready.into(), MARKER.into()]);
    local.peers.push(inbound(fixture, "edge", scope));
    let local = start_node(resolve(local)).await;

    let mut edge = fixture.cli("edge");
    let scope = PrefixInput::Many(vec![path.into(), ready.into(), MARKER.into()]);
    edge.peers.push(outbound(fixture, "local", &local, scope));
    edge.dial.push(dial(path, scheme));
    let edge = start_node(resolve(edge)).await;
    wait_for_peer(&edge).await;
    (local, edge)
}

/// Start an exposing node that connects to the dialing one and, by default,
/// lets it tunnel nowhere, though the dialing one allows `path`.
async fn start_with_default_scope(
    fixture: &Fixture,
    path: &str,
    scheme: &str,
    target: SocketAddr,
) -> (RunningNode, RunningNode) {
    let mut edge = fixture.cli("edge");
    edge.dial.push(dial(path, scheme));
    let scope = PrefixInput::One(path.into());
    edge.peers.push(inbound(fixture, "local", scope));
    let edge = start_node(resolve(edge)).await;

    let mut local = fixture.cli("local");
    local.expose.push(expose(path, format!("{scheme}{target}")));
    let scope = PrefixInput::default();
    local.peers.push(outbound(fixture, "edge", &edge, scope));
    let local = start_node(resolve(local)).await;
    wait_for_peer(&local).await;
    (local, edge)
}

// The relay handles expose no route-change event. Probe once per 10 ms
// (below the observed 21 ms idle propagation window described below).
const POLL_INTERVAL: Duration = Duration::from_millis(10);

async fn dial_tunnel(node: &RunningNode, path: &str) -> Result<stream::Dialed, stream::Error> {
    let dial = stream::Dial::new(KixelPath::new(path).unwrap());
    node.tunnels.as_ref().unwrap().dial(dial, None).await
}

async fn wait_for_tunnel(node: &RunningNode, path: &str) {
    kio::clock::timeout(TEST_TIMEOUT, async {
        loop {
            match dial_tunnel(node, path).await {
                Ok(dialed) => {
                    let mut answer = dialed.answer;
                    answer.accepted().await.expect("readiness tunnel accepted");
                    return;
                }
                Err(stream::Error::Refused(_)) => tokio::time::sleep(POLL_INTERVAL).await,
                Err(error) => panic!("readiness tunnel failed: {error}"),
            }
        }
    })
    .await
    .expect("tunnel route timeout");
}

async fn wait_for_flow(node: &RunningNode, path: &str) {
    kio::clock::timeout(TEST_TIMEOUT, async {
        loop {
            match dial_flow(node, path, "udp").await {
                Ok(_) => return,
                Err(stream::Error::Refused(_)) => tokio::time::sleep(POLL_INTERVAL).await,
                Err(error) => panic!("readiness flow failed: {error}"),
            }
        }
    })
    .await
    .expect("flow route timeout");
}

/// Where a peer with a narrow scope may still tunnel, for [`sync_tunnels`] and
/// [`sync_flows`]. No mapping claims it.
const MARKER: &str = "marker";

/// Wait until `to` heard of every tunnel claim `from` made before and may tell it
/// of: a link delivers claims in order, and [`MARKER`]'s comes last.
async fn sync_tunnels(from: &RunningNode, to: &RunningNode) {
    let claim = stream::Claim::new(KixelPath::new(MARKER).unwrap());
    let acceptor = from.tunnels.as_ref().unwrap().accept(claim).unwrap();
    kio::clock::timeout(TEST_TIMEOUT, async {
        tokio::join!(wait_for_tunnel(to, MARKER), async {
            acceptor.accept().await.accept();
        });
    })
    .await
    .expect("tunnel marker timeout");
}

/// [`sync_tunnels`], for the claims of flows.
async fn sync_flows(from: &RunningNode, to: &RunningNode) {
    let claim = stream::Claim::new(KixelPath::new(MARKER).unwrap());
    let acceptor = from.flows.as_ref().unwrap().accept(claim).unwrap();
    kio::clock::timeout(TEST_TIMEOUT, async {
        tokio::join!(wait_for_flow(to, MARKER), async {
            acceptor.accept().await.accept();
        });
    })
    .await
    .expect("flow marker timeout");
}

fn assert_out_of_scope(error: &stream::Error) {
    assert!(
        matches!(
            error,
            stream::Error::Refused(
                stream::RefuseCode::UNROUTABLE | stream::RefuseCode::UNAUTHORIZED
            )
        ),
        "scope refusal failed unexpectedly: {error}"
    );
}

async fn expect_refused_tunnel(node: &RunningNode, path: &str) {
    let result = within("scope refusal tunnel dial", dial_tunnel(node, path)).await;
    assert_out_of_scope(&result.expect_err("scope refusal opened a tunnel"));
}

async fn expect_refused_flow(node: &RunningNode, path: &str) {
    let result = within("scope refusal flow dial", dial_flow(node, path, "udp")).await;
    assert_out_of_scope(&result.expect_err("scope refusal opened a UDP flow"));
}

/// How long [`stays_refused`] watches a peer with no tunnel scope.
///
/// Only time can show this: such a peer runs no tunnel service at all, so it
/// sends nothing to mark when its claims would have arrived. With the scope
/// granted, its claim took at most 21 ms on an idle host and 119 ms with 80 of
/// these tests at once, so a second leaves room for a slower host.
const UNSCOPED_WAIT: Duration = Duration::from_secs(1);

async fn stays_refused(expect: impl AsyncFn()) {
    let deadline = tokio::time::Instant::now() + UNSCOPED_WAIT;
    loop {
        expect().await;
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        tokio::time::sleep(remaining.min(POLL_INTERVAL)).await;
    }
}

/// A target that only queues what reaches it, in the kernel. Once the nodes have
/// stopped, and so joined every proxy worker, an empty queue stays empty.
fn tcp_target() -> std::net::TcpListener {
    let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind target");
    target.set_nonblocking(true).expect("nonblocking target");
    target
}

/// [`tcp_target`], for UDP.
fn udp_target() -> std::net::UdpSocket {
    let target = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP target");
    target.set_nonblocking(true).expect("nonblocking target");
    target
}

/// Send one datagram to the dialing node, and wait until its flow was refused.
async fn expect_refused_datagram(bind: SocketAddr) {
    let (_guards, mut warnings) = UdpWarnings::collect();
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    client
        .send_to(b"must be refused", bind)
        .await
        .expect("send refused UDP packet");
    let warning = tokio::time::timeout(TEST_TIMEOUT, warnings.recv())
        .await
        .expect("UDP packet was not refused")
        .expect("UDP warnings");
    let client = client.local_addr().expect("UDP client address");
    assert!(
        warning.contains("UDP dial session stopped") && warning.contains(&client.to_string()),
        "unexpected UDP warning: {warning}"
    );
}

async fn dial_flow(
    node: &RunningNode,
    path: &str,
    protocol: &str,
) -> Result<kixel_net::datagram::Flow, stream::Error> {
    let dial = stream::Dial::new(KixelPath::new(path).unwrap()).with_protocol(protocol);
    let mut dialing = node.flows.as_ref().unwrap().dial(dial, None).await?;
    kio::wait(|waiter| dialing.poll_accepted(waiter)).await
}

async fn expect_reset(bind: SocketAddr) {
    // The RST can arrive before the client observes connect completion.
    let result = within("reset", async {
        tokio::net::TcpStream::connect(bind)
            .await?
            .read(&mut [0])
            .await
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::ConnectionReset);
}

async fn wait_for_peer(node: &RunningNode) {
    let mut peers = node.peers.clone();
    kio::clock::timeout(TEST_TIMEOUT, async move {
        loop {
            let snapshot = kio::wait(|waiter| peers.poll_changed(waiter))
                .await
                .expect("peer snapshot");
            let connected = snapshot
                .peers
                .iter()
                .any(|peer| !peer.connections.is_empty());
            if connected {
                return;
            }
        }
    })
    .await
    .expect("peer connection timeout");
}

#[tokio::test]
async fn tcp_proxy_bridge_preserves_large_payloads_and_half_close() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-test").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    let dialed = within(
        "dial test tunnel",
        kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter)),
    )
    .await
    .expect("dial test tunnel");
    let incoming = within("accept test tunnel", acceptor.accept()).await;
    let (far_send, far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let dial_recv = within("test tunnel answer", answer.accepted())
        .await
        .expect("accept test tunnel");

    let bind_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test dial listener");
    let dial_user = tokio::net::TcpStream::connect(bind_listener.local_addr().unwrap())
        .await
        .expect("connect test dial listener");
    let (proxy_client, _) = bind_listener
        .accept()
        .await
        .expect("accept test dial client");

    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test target listener");
    let target_connector = tokio::net::TcpStream::connect(target_listener.local_addr().unwrap())
        .await
        .expect("connect test target");
    let (target_user, _) = target_listener.accept().await.expect("accept test target");

    let left = tokio::spawn(crate::bridge_tcp_tunnel(
        crate::proxy::ProxyTcp::new(proxy_client).unwrap(),
        dialed.send,
        dial_recv,
    ));
    let right = tokio::spawn(crate::bridge_tcp_tunnel(
        crate::proxy::ProxyTcp::new(target_connector).unwrap(),
        far_send,
        far_recv,
    ));

    let payload = vec![0x5a; 1024 * 1024];
    let response = b"response after request EOF";
    let (mut dial_user, mut target_user) = (dial_user, target_user);
    within("write large payload", dial_user.write_all(&payload))
        .await
        .expect("write large payload");
    within("half-close request", dial_user.shutdown())
        .await
        .expect("half-close request");
    let mut received = vec![0; payload.len()];
    within("read large payload", target_user.read_exact(&mut received))
        .await
        .expect("read large payload");
    assert_eq!(received, payload);
    let mut eof = Vec::new();
    within("read request EOF", target_user.read_to_end(&mut eof))
        .await
        .expect("read request EOF");
    assert!(eof.is_empty());
    within("write response", target_user.write_all(response))
        .await
        .expect("write response");
    within("half-close response", target_user.shutdown())
        .await
        .expect("half-close response");
    let mut got = vec![0; response.len()];
    within("read response", dial_user.read_exact(&mut got))
        .await
        .expect("read response");
    assert_eq!(got, response);

    within("dial bridge task", left)
        .await
        .expect("dial bridge task");
    within("expose bridge task", right)
        .await
        .expect("expose bridge task");
}

#[tokio::test]
async fn tcp_proxy_reports_reset_and_refused_expose_target() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-refused").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    // Reserve the port without listening, so no other test can take it.
    let target = tokio::net::TcpSocket::new_v4().unwrap();
    target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let target_addr = target.local_addr().unwrap();
    let runtime = crate::ExposeRuntime {
        acceptor,
        target: target_addr.to_string(),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| {
            crate::run_expose(runtime, crate::FdBudget::new(usize::MAX), workers).await
        },
    ));

    let dialed = within(
        "dial refused target",
        kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter)),
    )
    .await
    .expect("dial refused target");
    let mut answer = dialed.answer;
    assert_eq!(
        within("refused target answer", answer.accepted())
            .await
            .unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    task.abort();

    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-reset").expect("reset path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim reset path");
    let dialed = within(
        "dial reset tunnel",
        kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter)),
    )
    .await
    .expect("dial reset tunnel");
    let incoming = within("accept reset tunnel", acceptor.accept()).await;
    let (mut far_send, _far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let mut recv = within("reset tunnel answer", answer.accepted())
        .await
        .expect("accept reset tunnel");
    far_send.reset(7);
    let error = within("read reset chunk", recv.read_chunk(16))
        .await
        .expect_err("remote reset must reach dialer");
    assert!(matches!(error, kixel_net::stream::Error::Reset(_)));
}

#[tokio::test]
async fn tcp_proxy_refuses_expose_connections_when_fd_budget_is_full() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-capacity").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let budget = crate::FdBudget::new(4);
    let runtime = crate::ExposeRuntime {
        acceptor,
        target: target.local_addr().unwrap().to_string(),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| crate::run_expose(runtime, budget, workers).await,
    ));

    let mut held = Vec::with_capacity(4);
    for _ in 0..4 {
        let mut dialed = within(
            "capacity dial",
            kio::wait(|w| switch.poll_dial(&stream::Dial::new(path.clone()), w)),
        )
        .await
        .unwrap();
        let recv = within("capacity accept", dialed.answer.accepted())
            .await
            .expect("capacity tunnel accepted");
        held.push((
            dialed.send,
            recv,
            within("capacity target accept", target.accept())
                .await
                .unwrap()
                .0,
        ));
    }
    let mut dialed = within(
        "over-capacity dial",
        kio::wait(|w| switch.poll_dial(&stream::Dial::new(path.clone()), w)),
    )
    .await
    .expect("dial over-capacity tunnel");
    assert_eq!(
        within("over-capacity answer", dialed.answer.accepted())
            .await
            .expect_err("over-capacity tunnel must be refused"),
        stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    drop(held);
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_handles_256_plus_concurrent_streams_on_one_mapping() {
    crate::proxy::raise_nofile_limit();
    const STREAMS: usize = 260;
    const PAYLOAD_LEN: usize = 4 * 1024;

    let fixture = Fixture::new();
    let path = "tcp-high-concurrency";
    let scope = PrefixInput::Many(vec![path.into(), MARKER.into()]);

    let target = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind high-concurrency target");
    let target_addr = target.local_addr().expect("target addr");

    let target_task = tokio::spawn(async move {
        let mut handlers = tokio::task::JoinSet::new();
        for _ in 0..STREAMS {
            let (mut socket, _) = target.accept().await.expect("accept target stream");
            handlers.spawn(async move {
                let mut buf = vec![0_u8; PAYLOAD_LEN];
                socket
                    .read_exact(&mut buf)
                    .await
                    .expect("target read payload");
                let mut eof = [0_u8; 1];
                assert_eq!(
                    socket.read(&mut eof).await.expect("target read EOF"),
                    0,
                    "expected clean half-close EOF"
                );
                socket.write_all(&buf).await.expect("target echo payload");
                socket.shutdown().await.expect("target half-close");
            });
        }
        while let Some(res) = handlers.join_next().await {
            res.expect("target stream task");
        }
    });

    let mut local_cli = fixture.cli("local");
    local_cli.expose.push(expose(path, target_addr.to_string()));
    local_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let mut local_cfg = resolve(local_cli);
    local_cfg.relay.kixel.peer.tunnels = 512;
    let local = start_node(local_cfg).await;

    let mut edge_cli = fixture.cli("edge");
    edge_cli
        .peers
        .push(outbound(&fixture, "local", &local, scope));
    edge_cli.dial.push(dial(path, ""));
    let mut edge_cfg = resolve(edge_cli);
    edge_cfg.relay.kixel.peer.tunnels = 512;
    let edge = start_node(edge_cfg).await;
    let bind_addr = edge.bound[0];

    wait_for_peer(&edge).await;
    sync_tunnels(&local, &edge).await;

    // Hold all 260 streams open concurrently before exchanging payloads so the
    // single mapping genuinely sustains >256 simultaneous tunnels (over 2x the
    // deleted 128 cap).
    let mut clients = Vec::with_capacity(STREAMS);
    for _ in 0..STREAMS {
        let stream = within(
            "connect concurrent TCP stream",
            tokio::net::TcpStream::connect(bind_addr),
        )
        .await
        .expect("connect dial listener");
        clients.push(stream);
    }

    let mut tasks = tokio::task::JoinSet::new();
    for (id, mut client) in clients.into_iter().enumerate() {
        tasks.spawn(async move {
            let mut payload = vec![0_u8; PAYLOAD_LEN];
            for (i, chunk) in payload.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let word = ((id as u32) << 16) | (i as u32);
                *chunk = word.to_le_bytes();
            }
            within("write concurrent stream", client.write_all(&payload))
                .await
                .expect("write payload");
            within("half-close concurrent stream", client.shutdown())
                .await
                .expect("half-close");
            let mut echoed = vec![0_u8; PAYLOAD_LEN];
            within("read concurrent echo", client.read_exact(&mut echoed))
                .await
                .expect("read echoed payload");
            assert_eq!(echoed, payload, "stream {id} payload mismatch");
            let mut eof = [0_u8; 1];
            assert_eq!(
                within("read concurrent EOF", client.read(&mut eof))
                    .await
                    .expect("read EOF"),
                0
            );
        });
    }
    while let Some(res) = tasks.join_next().await {
        res.expect("client stream task");
    }
    within("target accept task", target_task)
        .await
        .expect("target task");

    stop_node(edge).await;
    tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_two_mtls_kixel_nodes() {
    let fixture = Fixture::new();

    let path = "tcp";
    let payload = vec![0x37; 1024 * 1024];
    let response = b"response after request EOF".to_vec();
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream target");
    let target_addr = target_listener.local_addr().expect("target address");
    let expected_payload = payload.clone();
    let expected_response = response.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let (mut target, _) = target_listener
                .accept()
                .await
                .expect("accept upstream target");
            let mut received = Vec::new();
            if target.read_to_end(&mut received).await.is_err() {
                continue;
            }
            if received.is_empty() {
                continue;
            }
            assert_eq!(received, expected_payload);
            target
                .write_all(&expected_response)
                .await
                .expect("write proxied response");
            target.shutdown().await.expect("half-close upstream target");
            break;
        }
    });

    let mut nodes = start_chain(&fixture, path, "", target_addr, &[]).await;
    let edge = nodes.pop().expect("dialing node");
    let local = nodes.pop().expect("exposing node");
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, path).await;

    let mut client = tokio::time::timeout(TEST_TIMEOUT, tokio::net::TcpStream::connect(bind_addr))
        .await
        .expect("dial listener timeout")
        .expect("connect dial listener");
    within("write proxy payload", client.write_all(&payload))
        .await
        .expect("write proxy payload");
    within("half-close proxy request", client.shutdown())
        .await
        .expect("half-close proxy request");
    let mut got = vec![0; response.len()];
    tokio::time::timeout(TEST_TIMEOUT, client.read_exact(&mut got))
        .await
        .expect("proxy response timeout")
        .expect("read proxy response");
    assert_eq!(got, response);
    within("target task", target_task)
        .await
        .expect("target task");

    stop_node(edge).await;
    tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    let fixture = Fixture::new();
    let (path, ready) = ("tcp-refuse", "tcp-ready");
    let target = tcp_target();
    let addr = target.local_addr().expect("target address");
    let (local, edge) = start_without_inbound_scope(&fixture, path, ready, "", addr).await;
    wait_for_tunnel(&edge, ready).await;
    target.accept().expect("ready tunnel reached the target");

    sync_tunnels(&local, &edge).await;
    expect_refused_tunnel(&edge, path).await;
    expect_reset(edge.bound[0]).await;

    stop_node(edge).await;
    stop_node(local).await;
    let hit = target.accept().expect_err("refused peer reached target");
    assert_eq!(hit.kind(), ErrorKind::WouldBlock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    let fixture = Fixture::new();
    let path = "tcp-default-scope";
    let target = tcp_target();
    let addr = target.local_addr().expect("target address");
    let (local, edge) = start_with_default_scope(&fixture, path, "", addr).await;
    stays_refused(async || expect_refused_tunnel(&edge, path).await).await;
    expect_reset(edge.bound[0]).await;

    stop_node(local).await;
    stop_node(edge).await;
    let hit = target.accept().expect_err("default scope reached target");
    assert_eq!(hit.kind(), ErrorKind::WouldBlock);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_an_embedded_kixel_relay_hop() {
    let fixture = Fixture::new();

    let path = "tcp-hop";
    let payload = b"payload across embedded kixel relay";
    let response = b"hop response";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        loop {
            let (mut target, _) = target_listener.accept().await.expect("accept target");
            let mut received = Vec::new();
            if target.read_to_end(&mut received).await.is_err() || received.is_empty() {
                continue;
            }
            assert_eq!(received, payload);
            target
                .write_all(response)
                .await
                .expect("write target response");
            target.shutdown().await.expect("half-close target");
            break;
        }
    });

    let nodes = start_chain(&fixture, path, "", target_addr, &["upstream"]).await;
    for node in &nodes[1..] {
        wait_for_peer(node).await;
        wait_for_tunnel(node, path).await;
    }
    let bind_addr = nodes[2].bound[0];

    let mut client = within(
        "hop dial connect",
        tokio::net::TcpStream::connect(bind_addr),
    )
    .await
    .expect("connect dial listener");
    within("hop write payload", client.write_all(payload))
        .await
        .expect("write payload");
    within("hop half-close", client.shutdown())
        .await
        .expect("half-close request");
    let mut got = vec![0; response.len()];
    within("hop read response", client.read_exact(&mut got))
        .await
        .expect("read response");
    assert_eq!(got, response);
    within("hop target task", target_task)
        .await
        .expect("target task");

    for node in nodes.into_iter().rev() {
        stop_node(node).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_two_mtls_kixel_nodes() {
    let fixture = Fixture::new();

    let path = "udp";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        for _ in 0..2 {
            let (size, source) = target
                .recv_from(&mut packet)
                .await
                .expect("receive target packet");
            target
                .send_to(&packet[..size], source)
                .await
                .expect("echo target packet");
        }
    });

    let mut nodes = start_chain(&fixture, path, "udp://", target_addr, &[]).await;
    let edge = nodes.pop().expect("dialing node");
    let local = nodes.pop().expect("exposing node");
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    let other_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind second UDP client");
    let payload = b"udp across kixel";
    let other_payload = b"second client stays isolated";
    client
        .send_to(payload, bind_addr)
        .await
        .expect("send UDP proxy packet");
    other_client
        .send_to(other_payload, bind_addr)
        .await
        .expect("send second UDP proxy packet");
    let mut received = [0_u8; 128];
    let (size, _) = tokio::time::timeout(TEST_TIMEOUT, client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    let (size, _) = tokio::time::timeout(TEST_TIMEOUT, other_client.recv_from(&mut received))
        .await
        .expect("second UDP proxy response timeout")
        .expect("receive second UDP proxy response");
    assert_eq!(&received[..size], other_payload);

    within("target task", target_task)
        .await
        .expect("target task");
    stop_node(edge).await;
    tokio::net::UdpSocket::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_an_embedded_kixel_relay_hop() {
    let fixture = Fixture::new();

    let path = "udp-hop";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        let (size, source) = target
            .recv_from(&mut packet)
            .await
            .expect("receive target packet");
        target
            .send_to(&packet[..size], source)
            .await
            .expect("send target response");
    });

    let nodes = start_chain(&fixture, path, "udp://", target_addr, &["upstream"]).await;
    for node in &nodes[1..] {
        wait_for_peer(node).await;
        wait_for_flow(node, path).await;
    }
    let bind_addr = nodes[2].bound[0];

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    let payload = b"udp across embedded relay";
    client
        .send_to(payload, bind_addr)
        .await
        .expect("send UDP proxy packet");
    let mut received = [0_u8; 128];
    let (size, _) = tokio::time::timeout(TEST_TIMEOUT, client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    within("target task", target_task)
        .await
        .expect("target task");

    for node in nodes.into_iter().rev() {
        stop_node(node).await;
    }
}

// One thread, so [`UdpWarnings`] hears the proxies.
#[tokio::test]
async fn udp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    let fixture = Fixture::new();
    let (path, ready) = ("udp-refuse-inbound", "udp-ready-inbound");
    let target = udp_target();
    let addr = target.local_addr().expect("target address");
    let (local, edge) = start_without_inbound_scope(&fixture, path, ready, "udp://", addr).await;
    wait_for_flow(&edge, ready).await;

    sync_flows(&local, &edge).await;
    expect_refused_flow(&edge, path).await;
    expect_refused_datagram(edge.bound[0]).await;

    stop_node(edge).await;
    stop_node(local).await;
    let hit = target
        .recv_from(&mut [0])
        .expect_err("refused UDP reached target");
    assert_eq!(hit.kind(), ErrorKind::WouldBlock);
}

// One thread, so [`UdpWarnings`] hears the proxies.
#[tokio::test]
async fn udp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    let fixture = Fixture::new();
    let path = "udp-default-scope";
    let target = udp_target();
    let addr = target.local_addr().expect("target address");
    let (local, edge) = start_with_default_scope(&fixture, path, "udp://", addr).await;
    stays_refused(async || expect_refused_flow(&edge, path).await).await;
    expect_refused_datagram(edge.bound[0]).await;

    stop_node(local).await;
    stop_node(edge).await;
    let hit = target
        .recv_from(&mut [0])
        .expect_err("default scope reached target");
    assert_eq!(hit.kind(), ErrorKind::WouldBlock);
}

#[tokio::test]
async fn proxy_tcp_resets_refused_answers_and_shutdown_clients() {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    cli.dial.push(dial("held", ""));
    let node = start_node(resolve(cli)).await;
    let addr = node.bound[0];
    let acceptor = node
        .tunnels
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("held").unwrap()))
        .unwrap();
    tokio::join!(expect_reset(addr), async {
        within("refused answer accept", acceptor.accept())
            .await
            .refuse(stream::RefuseCode::REFUSED);
    });
    let mut pending = within("pending TCP connect", tokio::net::TcpStream::connect(addr))
        .await
        .unwrap();
    let _unanswered = within("unanswered TCP accept", acceptor.accept()).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let client = within("held TCP connect", tokio::net::TcpStream::connect(addr))
            .await
            .unwrap();
        held.push((
            client,
            within("held TCP accept", acceptor.accept()).await.accept(),
        ));
    }
    let (client, (send, recv)) = &mut held[0];
    within("held client shutdown", client.shutdown())
        .await
        .unwrap();
    assert!(
        within("held client EOF", recv.read_chunk(1))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        within("held write", send.write(b"partial")).await.unwrap(),
        7
    );
    let mut data = [0; 7];
    within("held read", client.read_exact(&mut data))
        .await
        .unwrap();
    assert_eq!(&data, b"partial");
    stop_node(node).await;
    for client in held
        .iter_mut()
        .map(|(client, _)| client)
        .chain([&mut pending])
    {
        assert_eq!(
            within("shutdown client reset", client.read(&mut [0]))
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionReset
        );
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .expect("shutdown with live tunnels");
}

#[tokio::test]
async fn udp_single_mapping_keeps_260_distinct_clients_across_mtls() {
    // macOS shells commonly start with 256 FDs. Exercise the same process
    // startup as the node without changing the shared runner's limits.
    #[cfg(unix)]
    if std::env::var_os("KIXEL_UDP_FD_CHILD").is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env("KIXEL_UDP_FD_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        return;
    }
    crate::proxy::raise_nofile_limit();
    let fixture = Fixture::new();
    let service = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let nodes = start_chain(
        &fixture,
        "many",
        "udp://",
        service.local_addr().unwrap(),
        &[],
    )
    .await;
    let edge = &nodes[1];
    wait_for_peer(edge).await;
    wait_for_flow(edge, "many").await;
    let mut held = Vec::new();
    let mut sources = std::collections::HashSet::new();
    for id in 0..260u16 {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(edge.bound[0]).await.unwrap();
        client.send(&id.to_be_bytes()).await.unwrap();
        let mut buf = [0; 3];
        let (n, source) = within("new client at target", service.recv_from(&mut buf))
            .await
            .unwrap();
        assert_eq!(&buf[..n], &id.to_be_bytes());
        assert!(sources.insert(source));
        held.push((client, source, id));
    }
    assert_eq!(edge.udp_sessions[0].len(), held.len());
    for (client, source, id) in held {
        service.send_to(&id.to_be_bytes(), source).await.unwrap();
        let mut buf = [0; 3];
        let n = within("reply to original client", client.recv(&mut buf))
            .await
            .unwrap();
        assert_eq!(&buf[..n], &id.to_be_bytes());
    }
    let addr = edge.bound[0];
    for node in nodes.into_iter().rev() {
        stop_node(node).await;
    }
    tokio::net::UdpSocket::bind(addr)
        .await
        .expect("listener released");
}

#[tokio::test]
async fn udp_churn_releases_the_only_peer_slot_and_removes_every_registration() {
    let fixture = Fixture::new();
    let scope = PrefixInput::Many(vec!["churn".into(), MARKER.into()]);
    let mut local = fixture.cli("local");
    local.kixel = Some(true);
    local.peers.push(inbound(&fixture, "edge", scope.clone()));
    let mut config = resolve(local);
    config.relay.kixel.peer.flows = 1;
    let local = start_node(config).await;
    let acceptor = local
        .flows
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("churn").unwrap()))
        .unwrap();
    let mut edge = fixture.cli("edge");
    edge.peers.push(outbound(&fixture, "local", &local, scope));
    edge.dial.push(dial("churn", "udp://"));
    let mut config = resolve(edge);
    config.relay.kixel.peer.flows = 1;
    let edge = start_node(config).await;
    wait_for_peer(&edge).await;
    sync_flows(&local, &edge).await;
    let sessions = &edge.udp_sessions[0];
    let mut client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for id in 0..64u8 {
        if id % 2 == 0 {
            client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        }
        client.send_to(&[id], edge.bound[0]).await.unwrap();
        let incoming = within("reclaimed peer slot", acceptor.accept()).await;
        assert_eq!(sessions.len(), 1);
        if id % 4 == 0 {
            // Force the stale datagram into this handshake before refusal.
            let (_guards, mut warnings) = UdpWarnings::collect();
            client.send_to(b"stale", edge.bound[0]).await.unwrap();
            client.send_to(b"barrier", edge.bound[0]).await.unwrap();
            let warning = within("handshake full", warnings.recv()).await.unwrap();
            assert!(warning.contains("full proxy handshake"), "{warning}");
            incoming.refuse(stream::RefuseCode::REFUSED);
        } else {
            let flow = incoming.accept();
            let packet = within("fresh client packet", kio::wait(|w| flow.poll_recv(w)))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&packet[..], &[id]);
        }
        within("worker removes registration", async {
            while sessions.len() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }
    stop_node(edge).await;
    stop_node(local).await;
}

// Stall the local switch reader so received Bytes still own exactly the
// allocations retained by Half::push. Another client is the FIFO barrier.
#[tokio::test]
async fn udp_stalled_flow_does_not_pin_receive_slabs() {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    cli.dial.push(dial("stall", "udp://"));
    let node = start_node(resolve(cli)).await;
    let acceptor = node
        .flows
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("stall").unwrap()))
        .unwrap();
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let barrier = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"open", node.bound[0]).await.unwrap();
    let flow = within("stalled flow", acceptor.accept()).await.accept();
    let _ = within("open", kio::wait(|w| flow.poll_recv(w)))
        .await
        .unwrap()
        .unwrap();
    for id in 0..32 {
        client.send_to(&[id; 64], node.bound[0]).await.unwrap();
    }
    barrier.send_to(b"barrier", node.bound[0]).await.unwrap();
    let _barrier = within("all packets queued", acceptor.accept()).await;
    for id in 0..32 {
        let bytes = within("stalled datagram", kio::wait(|w| flow.poll_recv(w)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..], &[id; 64]);
        let allocation = bytes.try_into_mut().expect("independent packet ownership");
        assert_eq!(allocation.capacity(), 64);
    }
    stop_node(node).await;
}

// The first dial stays unanswered, so its worker can't drain its queue.
// Accepting the next client's dial synchronizes with the listener after
// the burst, without waiting for a missing datagram.
#[tokio::test]
async fn proxy_udp_dial_buffers_only_during_handshake() {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    cli.dial.push(dial("held", "udp://"));
    let node = start_node(resolve(cli)).await;
    let acceptor = node
        .flows
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("held").unwrap()))
        .unwrap();
    let bind = node.bound[0];
    let (_guards, mut warnings) = UdpWarnings::collect();
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    first.send_to(b"first", bind).await.unwrap();
    let pending = within("pending UDP accept", acceptor.accept()).await;
    for n in 0..=1 {
        first.send_to(&[n], bind).await.unwrap();
    }
    let barrier = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    barrier.send_to(b"held", bind).await.unwrap();
    let _held = within("held UDP accept", acceptor.accept()).await.accept();
    let warning = warnings.try_recv().expect("third packet was not dropped");
    assert!(
        warning.contains("full proxy handshake")
            && warning.contains(&first.local_addr().unwrap().to_string()),
        "{warning}"
    );
    assert!(warnings.try_recv().is_err());
    let first_flow = pending.accept();
    for n in 0..=1 {
        let packet = within(
            "queued UDP datagram",
            kio::wait(|w| first_flow.poll_recv(w)),
        )
        .await
        .unwrap()
        .unwrap();
        if n == 0 {
            assert_eq!(&packet[..], b"first");
        } else {
            assert_eq!(&packet[..], &[n - 1]);
        }
    }
    stop_node(node).await;
}

#[tokio::test]
async fn proxy_udp_refuses_unsupported_protocol_failed_setup_and_drains_live_flows() {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    let service = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.expose.push(expose(
        "limit",
        format!("udp://{}", service.local_addr().unwrap()),
    ));
    cli.expose
        .push(expose("invalid", "udp://localhost:53".into()));
    let mut config = resolve(cli);
    // Inject a deterministic resolver failure after upfront HOST:PORT validation.
    config.proxy.expose[1].target = "bad-address".into();
    let node = start_node(config).await;
    assert_eq!(
        within("unsupported protocol dial", dial_flow(&node, "limit", "ip"))
            .await
            .unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::UNSUPPORTED_PROTOCOL)
    );
    assert_eq!(
        within("invalid expose dial", dial_flow(&node, "invalid", "udp"))
            .await
            .unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            within(
                "UDP session capacity dial",
                dial_flow(&node, "limit", "udp"),
            )
            .await
            .unwrap(),
        );
    }
    stop_node(node).await;
    for flow in held {
        assert!(
            within(
                "UDP flow close after shutdown",
                kio::wait(|waiter| flow.poll_recv(waiter)),
            )
            .await
            .unwrap()
            .is_none()
        );
    }
}

#[tokio::test]
async fn proxy_fatal_error_or_panic_stops_node_and_releases_listeners() {
    for panic in [false, true] {
        let fixture = Fixture::new();
        let mut cli = fixture.cli("local");
        cli.dial.push(dial("fatal", "udp://"));
        let config = resolve(cli);
        let (builder, cluster_trigger) = crate::build_relay(config.relay);
        let relay = builder.load().await.unwrap();
        let mut proxies = crate::spawn_proxies(&config.proxy, &relay).await.unwrap();
        let addr = proxies.bound[0];
        let ready = relay.ready();
        proxies.tasks.spawn(async move {
            ready.wait().await.unwrap();
            assert!(!panic, "injected panic");
            anyhow::bail!("injected failure")
        });
        let error = crate::run_node(relay, cluster_trigger, config.policy, proxies)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(if panic {
            "injected panic"
        } else {
            "injected failure"
        }));
        tokio::net::UdpSocket::bind(addr)
            .await
            .expect("fatal shutdown");
    }
}

async fn dial_tunnel_protocol(
    node: &RunningNode,
    path: &str,
    protocol: &str,
) -> Result<stream::Dialed, stream::Error> {
    let dial = stream::Dial::new(KixelPath::new(path).unwrap()).with_protocol(protocol);
    node.tunnels.as_ref().unwrap().dial(dial, None).await
}

async fn read_tunnel_exact(recv: &mut stream::RecvStream, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let remaining = len - out.len();
        let chunk = tokio::time::timeout(Duration::from_secs(10), recv.read_chunk(remaining))
            .await
            .expect("tunnel read timeout")
            .expect("tunnel read failed")
            .expect("unexpected tunnel EOF");
        out.extend_from_slice(&chunk);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_sends_early_data_before_accept_and_resets_refused_early_writes() {
    let fixture = Fixture::new();
    let path = "svc/early";
    let scope = PrefixInput::Many(vec![path.into(), MARKER.into()]);

    let mut local_cli = fixture.cli("local");
    local_cli.kixel = Some(true);
    local_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let local = start_node(resolve(local_cli)).await;
    let acceptor = local
        .tunnels
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new(path).unwrap()))
        .expect("claim early path");

    let mut edge_cli = fixture.cli("edge");
    edge_cli
        .peers
        .push(outbound(&fixture, "local", &local, scope));
    edge_cli.dial.push(dial(path, ""));
    let edge = start_node(resolve(edge_cli)).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    sync_tunnels(&local, &edge).await;

    // 1. Early bytes arrive on `incoming.recv()` BEFORE `incoming.accept()` is called.
    let mut client = tokio::net::TcpStream::connect(bind_addr)
        .await
        .expect("connect early dial");
    let early = b"hello-0rtt";
    let tail = b"-after-accept";
    client.write_all(early).await.expect("write early bytes");

    let mut incoming = tokio::time::timeout(Duration::from_secs(10), acceptor.accept())
        .await
        .expect("accept early incoming");
    assert_eq!(incoming.protocol(), "tcp");
    let received_early = read_tunnel_exact(incoming.recv(), early.len()).await;
    assert_eq!(received_early, early);

    let (mut far_send, mut far_recv) = incoming.accept();
    client.write_all(tail).await.expect("write tail bytes");
    client.shutdown().await.expect("half-close client");
    let received_tail = read_tunnel_exact(&mut far_recv, tail.len()).await;
    assert_eq!(received_tail, tail);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), far_recv.read_chunk(16))
            .await
            .expect("EOF timeout")
            .expect("EOF read")
            .is_none()
    );
    let reply = b"0rtt-ok";
    let written = far_send.write(reply).await.expect("write reply");
    assert_eq!(written, reply.len());
    far_send.finish().expect("finish reply");
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut got))
        .await
        .expect("client reply timeout")
        .expect("client read reply");
    assert_eq!(got, reply);

    // 2. A refused dial after early bytes are written still delivers SO_LINGER(0) RST.
    let mut refused_client = tokio::net::TcpStream::connect(bind_addr)
        .await
        .expect("connect refused early dial");
    let early_refused = b"refuse-after-early";
    refused_client
        .write_all(early_refused)
        .await
        .expect("write early bytes before refusal");
    let mut incoming = tokio::time::timeout(Duration::from_secs(10), acceptor.accept())
        .await
        .expect("accept refused incoming");
    assert_eq!(incoming.protocol(), "tcp");
    let got_early = read_tunnel_exact(incoming.recv(), early_refused.len()).await;
    assert_eq!(got_early, early_refused);
    incoming.refuse(stream::RefuseCode::REFUSED);

    let err = tokio::time::timeout(Duration::from_secs(5), refused_client.read(&mut [0]))
        .await
        .expect("reset timeout")
        .expect_err("refused early write must reset local TCP socket");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);

    drop(acceptor);
    stop_node(edge).await;
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_preserves_replay_budget_across_pooled_no_capacity_failover() {
    let fixture = Fixture::new();
    let path = "svc/pool";
    let scope = PrefixInput::Many(vec![path.into(), MARKER.into()]);
    let budget = kixel_net::stream::Limits::default().buffer;
    let payload: Vec<u8> = (0..(budget * 4)).map(|i| (i % 251) as u8).collect();
    let reply = b"failover-ok".to_vec();

    // Replica 2 runs a real `--expose` targeting `target2`.
    let target2 = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind replica 2 target");
    let target2_addr = target2.local_addr().expect("replica 2 target addr");

    let mut replica2_cli = fixture.cli("upstream");
    replica2_cli
        .expose
        .push(expose(path, target2_addr.to_string()));
    replica2_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let replica2 = start_node(resolve(replica2_cli)).await;

    // Replica 1 joins the same pool later so replica 2 holds load=1 and `Loads::pick`
    // deterministically sends the pooled dial to replica 1 first.
    let mut replica1_cli = fixture.cli("local");
    replica1_cli.kixel = Some(true);
    replica1_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let replica1 = start_node(resolve(replica1_cli)).await;

    let mut edge_cli = fixture.cli("edge");
    edge_cli
        .peers
        .push(outbound(&fixture, "upstream", &replica2, scope.clone()));
    edge_cli
        .peers
        .push(outbound(&fixture, "local", &replica1, scope));
    edge_cli.dial.push(dial(path, ""));
    let edge = start_node(resolve(edge_cli)).await;
    let bind_addr = edge.bound[0];

    // Wait until both peer links are established, then pin load=1 on replica 2
    // before replica 1 announces `svc/pool`. Only replica 1 ever claims `MARKER`,
    // avoiding stale `MARKER` withdrawals across peers.
    let mut peers = edge.peers.clone();
    kio::clock::timeout(Duration::from_secs(10), async move {
        loop {
            let snapshot = kio::wait(|waiter| peers.poll_changed(waiter))
                .await
                .expect("peer snapshot");
            if snapshot
                .peers
                .iter()
                .filter(|peer| !peer.connections.is_empty())
                .count()
                == 2
            {
                return;
            }
        }
    })
    .await
    .expect("both peer connections timeout");

    let (held_send, held_recv) = kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            match dial_tunnel_protocol(&edge, path, "tcp").await {
                Ok(mut dialed) => {
                    let recv = dialed
                        .answer
                        .accepted()
                        .await
                        .expect("accept held tunnel on replica 2");
                    return (dialed.send, recv);
                }
                Err(stream::Error::Refused(stream::RefuseCode::UNROUTABLE)) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("held tunnel on replica 2 failed: {error}"),
            }
        }
    })
    .await
    .expect("replica 2 route timeout");
    let (held_target, _) = target2.accept().await.expect("accept held backend socket");

    let replica1_acceptor = replica1
        .tunnels
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new(path).unwrap()))
        .expect("claim replica 1 pool path");
    sync_tunnels(&replica1, &edge).await;

    let expected_payload = payload.clone();
    let expected_reply = reply.clone();
    let target2_task = tokio::spawn(async move {
        let (mut socket, _) = target2
            .accept()
            .await
            .expect("accept failover backend socket");
        let mut received = Vec::with_capacity(expected_payload.len());
        socket
            .read_to_end(&mut received)
            .await
            .expect("read replayed + remaining payload");
        assert_eq!(received.len(), expected_payload.len());
        assert_eq!(received, expected_payload);
        socket
            .write_all(&expected_reply)
            .await
            .expect("write failover reply");
        socket.shutdown().await.expect("half-close failover target");
    });

    // Client immediately uploads 256 KiB (> 64 KiB replay budget) and half-closes.
    let mut client = tokio::net::TcpStream::connect(bind_addr)
        .await
        .expect("connect pooled dial");
    let upload_payload = payload.clone();
    let (mut client_read, mut client_write) = client.split();
    let write_task = async move {
        client_write
            .write_all(&upload_payload)
            .await
            .expect("write full 256 KiB upload");
        client_write
            .shutdown()
            .await
            .expect("half-close pooled upload");
    };

    let replica1_task = async {
        let mut incoming =
            tokio::time::timeout(Duration::from_secs(10), replica1_acceptor.accept())
                .await
                .expect("replica 1 must receive pooled dial first");
        assert_eq!(incoming.protocol(), "tcp");
        // Drain the entire replay budget before refusing; without pre-accept capping,
        // byte `budget + 1` would release `pipe::Replay` and turn failover into a reset.
        let early = read_tunnel_exact(incoming.recv(), budget).await;
        assert_eq!(early, &payload[..budget]);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), incoming.recv().read_chunk(1))
                .await
                .is_err(),
            "dialer exceeded pre-accept replay budget before accepted()"
        );
        incoming.refuse(stream::RefuseCode::NO_CAPACITY);
    };

    let read_task = async move {
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client_read.read_to_end(&mut got))
            .await
            .expect("failover reply timeout")
            .expect("read failover reply");
        assert_eq!(got, reply);
    };

    tokio::join!(write_task, replica1_task, read_task);
    target2_task.await.expect("replica 2 target task");

    drop((held_send, held_recv, held_target, replica1_acceptor));
    stop_node(edge).await;
    stop_node(replica1).await;
    stop_node(replica2).await;
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_and_udp_expose_refuse_suffix_paths_with_unroutable() {
    let fixture = Fixture::new();
    let path = "svc/db";
    let suffix = "svc/db/extra";
    let scope = PrefixInput::Many(vec![path.into(), MARKER.into()]);
    let tcp_backend = tcp_target();
    let udp_backend = udp_target();

    let mut local_cli = fixture.cli("local");
    local_cli
        .expose
        .push(expose(path, tcp_backend.local_addr().unwrap().to_string()));
    local_cli.expose.push(expose(
        path,
        format!("udp://{}", udp_backend.local_addr().unwrap()),
    ));
    local_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let local = start_node(resolve(local_cli)).await;

    let mut edge_cli = fixture.cli("edge");
    edge_cli
        .peers
        .push(outbound(&fixture, "local", &local, scope));
    edge_cli.dial.push(dial(suffix, "udp://"));
    let edge = start_node(resolve(edge_cli)).await;
    wait_for_peer(&edge).await;
    sync_tunnels(&local, &edge).await;
    sync_flows(&local, &edge).await;

    // TCP suffix dial must be refused with UNROUTABLE.
    let mut dialed = dial_tunnel_protocol(&edge, suffix, "tcp")
        .await
        .expect("route TCP suffix dial to claim");
    assert_eq!(
        dialed
            .answer
            .accepted()
            .await
            .expect_err("TCP suffix path must be refused"),
        stream::Error::Refused(stream::RefuseCode::UNROUTABLE)
    );

    // UDP suffix dial must be refused with UNROUTABLE.
    assert_eq!(
        dial_flow(&edge, suffix, "udp")
            .await
            .expect_err("UDP suffix path must be refused"),
        stream::Error::Refused(stream::RefuseCode::UNROUTABLE)
    );

    // Also send through a real local UDP --dial mapping. This catches a guard
    // that refuses the flow after connecting the static UDP target.
    expect_refused_datagram(edge.bound[0]).await;

    stop_node(edge).await;
    stop_node(local).await;

    assert_eq!(
        tcp_backend
            .accept()
            .expect_err("refused TCP suffix reached backend")
            .kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        udp_backend
            .recv_from(&mut [0])
            .expect_err("refused UDP suffix reached backend")
            .kind(),
        ErrorKind::WouldBlock
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_expose_accepts_empty_and_tcp_protocols_and_refuses_others() {
    let fixture = Fixture::new();
    let path = "svc/proto";
    let scope = PrefixInput::Many(vec![path.into(), MARKER.into()]);
    let backend = tcp_target();

    let mut local_cli = fixture.cli("local");
    local_cli
        .expose
        .push(expose(path, backend.local_addr().unwrap().to_string()));
    local_cli
        .peers
        .push(inbound(&fixture, "edge", scope.clone()));
    let local = start_node(resolve(local_cli)).await;

    let mut edge_cli = fixture.cli("edge");
    edge_cli
        .peers
        .push(outbound(&fixture, "local", &local, scope));
    let edge = start_node(resolve(edge_cli)).await;
    wait_for_peer(&edge).await;
    sync_tunnels(&local, &edge).await;

    // Non-TCP protocols must be refused with UNSUPPORTED_PROTOCOL without touching the backend.
    for rejected in ["udp", "http"] {
        let mut dialed = dial_tunnel_protocol(&edge, path, rejected)
            .await
            .expect("route rejected protocol dial");
        assert_eq!(
            dialed
                .answer
                .accepted()
                .await
                .expect_err("unsupported TCP protocol must be refused"),
            stream::Error::Refused(stream::RefuseCode::UNSUPPORTED_PROTOCOL)
        );
    }
    assert_eq!(
        backend
            .accept()
            .expect_err("refused protocol reached backend")
            .kind(),
        ErrorKind::WouldBlock
    );

    // Both "" (backward compatibility) and "tcp" succeed and reach the backend.
    for allowed in ["", "tcp"] {
        let mut dialed = dial_tunnel_protocol(&edge, path, allowed)
            .await
            .expect("route allowed protocol dial");
        let _recv = dialed
            .answer
            .accepted()
            .await
            .expect("allowed TCP protocol must succeed");
        let (server_socket, _) = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match backend.accept() {
                    Ok(pair) => break pair,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await;
                    }
                    Err(err) => panic!("backend accept failed: {err}"),
                }
            }
        })
        .await
        .expect("backend accept timeout");
        server_socket
            .set_nonblocking(true)
            .expect("nonblocking backend socket");
        let mut server_socket =
            tokio::net::TcpStream::from_std(server_socket).expect("tokio backend socket");
        let msg = format!("ok-{allowed}");
        let written = dialed.send.write(msg.as_bytes()).await.expect("write");
        assert_eq!(written, msg.len());
        dialed.send.finish().expect("finish");
        let mut got = vec![0; msg.len()];
        tokio::time::timeout(Duration::from_secs(5), server_socket.read_exact(&mut got))
            .await
            .expect("read backend timeout")
            .expect("read backend");
        assert_eq!(got, msg.as_bytes());
    }

    stop_node(edge).await;
    stop_node(local).await;
}
