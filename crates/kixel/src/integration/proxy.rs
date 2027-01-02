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
        async move |workers| crate::run_expose(runtime, workers).await,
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
async fn tcp_proxy_refuses_connections_over_the_mapping_limit() {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    let path = "tcp-capacity";
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    cli.expose
        .push(expose(path, target.local_addr().unwrap().to_string()));
    let node = start_node(resolve(cli)).await;

    let mut held = Vec::with_capacity(crate::PROXY_MAX_CONNECTIONS);
    for _ in 0..crate::PROXY_MAX_CONNECTIONS {
        let mut dialed = within("capacity dial", dial_tunnel(&node, path))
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
    let mut dialed = within("over-capacity dial", dial_tunnel(&node, path))
        .await
        .expect("dial over-capacity tunnel");
    assert_eq!(
        within("over-capacity answer", dialed.answer.accepted())
            .await
            .expect_err("over-capacity tunnel must be refused"),
        stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    stop_node(node).await;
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
async fn proxy_tcp_resets_refused_answers_and_over_capacity_clients() {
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
    for _ in 1..crate::PROXY_MAX_CONNECTIONS {
        let client = within("held TCP connect", tokio::net::TcpStream::connect(addr))
            .await
            .unwrap();
        held.push((
            client,
            within("held TCP accept", acceptor.accept()).await.accept(),
        ));
    }
    tokio::select! {
        () = expect_reset(addr) => {}
        _ = acceptor.accept() => panic!("over-capacity TCP tunnel opened"),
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

// The first dial stays unanswered, so its worker can't drain its queue.
// Accepting the next client's dial synchronizes with the listener after
// the burst, without waiting for a missing datagram.
#[tokio::test]
async fn proxy_udp_dial_bounds_each_queue_and_the_session_table() {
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
    for n in 0..=64 {
        first.send_to(&[n], bind).await.unwrap();
    }
    let mut held = Vec::new();
    for _ in 1..crate::udp::UDP_MAX_SESSIONS {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"held", bind).await.unwrap();
        held.push((
            client,
            within("held UDP accept", acceptor.accept()).await.accept(),
        ));
    }
    let warning = warnings.try_recv().expect("packet 65 was not dropped");
    assert!(
        warning.contains("full proxy session queue")
            && warning.contains(&first.local_addr().unwrap().to_string()),
        "{warning}"
    );
    assert!(warnings.try_recv().is_err());
    let first_flow = pending.accept();
    for n in 0..=64 {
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
    let extra = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    extra.send_to(b"excess", bind).await.unwrap();
    within("UDP session limit warning", async {
        tokio::select! {
            _ = acceptor.accept() => panic!("over-capacity UDP session opened"),
            warning = warnings.recv() => {
                let warning = warning.unwrap();
                assert!(warning.contains("session limit") && warning.contains(&extra.local_addr().unwrap().to_string()), "{warning}");
            }
        }
    })
    .await;
    stop_node(node).await;
}

#[tokio::test]
async fn proxy_udp_refuses_unsupported_protocol_failed_setup_and_excess_flows() {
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
    for _ in 0..crate::udp::UDP_MAX_SESSIONS {
        held.push(
            within(
                "UDP session capacity dial",
                dial_flow(&node, "limit", "udp"),
            )
            .await
            .unwrap(),
        );
    }
    assert_eq!(
        within("over-capacity UDP dial", dial_flow(&node, "limit", "udp"))
            .await
            .unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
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
        let relay = moq_relay::Relay::load(config.relay).await.unwrap();
        let mut proxies = crate::spawn_proxies(&config.proxy, &relay).await.unwrap();
        let addr = proxies.bound[0];
        let ready = relay.ready();
        proxies.tasks.spawn(async move {
            ready.wait().await.unwrap();
            assert!(!panic, "injected panic");
            anyhow::bail!("injected failure")
        });
        let error = crate::run_node(relay, config.policy, proxies)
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
