//! `1:1` TCP and UDP proxying between nodes.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use kixel_net::{
    Path as KixelPath, stream,
    transport::poll::{RecvStream as _, SendStream as _},
};
use moq_auth::{Algorithm, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{RunningNode, mesh_files, node_cli, start_node, stop_node};

fn inbound_tunnel_endpoint(id: &str, hash: &str, path: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: None,
        id: Some(id.into()),
        root: None,
        cert_hashes: vec![crate::CertificateHash::Text(hash.into())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    }
}

async fn wait_for_tunnel(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("readiness path");
    let tunnels = node.tunnels.clone().expect("kixel enabled");
    kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            match tunnels
                .dial(kixel_net::stream::Dial::new(path.clone()), None)
                .await
            {
                Ok(dialed) => {
                    let mut answer = dialed.answer;
                    answer.accepted().await.expect("readiness tunnel accepted");
                    return;
                }
                Err(kixel_net::stream::Error::Refused(_)) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("readiness tunnel failed: {error}"),
            }
        }
    })
    .await
    .expect("tunnel route timeout");
}

async fn wait_for_flow(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("readiness path");
    let flows = node.flows.clone().expect("kixel enabled");
    kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            let dial = kixel_net::stream::Dial::new(path.clone()).with_protocol("udp");
            match flows.dial(dial, None).await {
                Ok(mut dialing) => match kio::wait(|waiter| dialing.poll_accepted(waiter)).await {
                    Ok(flow) => {
                        drop(flow);
                        return;
                    }
                    Err(kixel_net::stream::Error::Refused(_)) => {}
                    Err(error) => panic!("readiness flow failed: {error}"),
                },
                Err(kixel_net::stream::Error::Refused(_)) => {}
                Err(error) => panic!("readiness flow dial failed: {error}"),
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("flow route timeout");
}

async fn wait_for_refused_tunnel(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("refusal path");
    let tunnels = node.tunnels.clone().expect("kixel enabled");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut saw_refusal = false;
    while tokio::time::Instant::now() < deadline {
        match tunnels
            .dial(kixel_net::stream::Dial::new(path.clone()), None)
            .await
        {
            Ok(_) => panic!("scope refusal unexpectedly opened a tunnel"),
            Err(kixel_net::stream::Error::Refused(code)) => {
                assert!(
                    matches!(
                        code,
                        kixel_net::stream::RefuseCode::UNROUTABLE
                            | kixel_net::stream::RefuseCode::UNAUTHORIZED
                    ),
                    "unexpected refusal code {code:?}"
                );
                saw_refusal = true;
            }
            Err(error) => panic!("scope refusal failed unexpectedly: {error}"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(saw_refusal, "scope refusal did not return a refusal");
}

async fn wait_for_refused_flow(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("refusal path");
    let flows = node.flows.clone().expect("kixel enabled");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut saw_refusal = false;
    while tokio::time::Instant::now() < deadline {
        let dial = kixel_net::stream::Dial::new(path.clone()).with_protocol("udp");
        match flows.dial(dial, None).await {
            Ok(mut dialing) => match kio::wait(|waiter| dialing.poll_accepted(waiter)).await {
                Ok(_) => panic!("scope refusal unexpectedly opened a UDP flow"),
                Err(kixel_net::stream::Error::Refused(code)) => {
                    assert!(
                        matches!(
                            code,
                            kixel_net::stream::RefuseCode::UNROUTABLE
                                | kixel_net::stream::RefuseCode::UNAUTHORIZED
                        ),
                        "unexpected UDP refusal code {code:?}"
                    );
                    saw_refusal = true;
                }
                Err(error) => panic!("UDP scope refusal failed unexpectedly: {error}"),
            },
            Err(kixel_net::stream::Error::Refused(code)) => {
                assert!(
                    matches!(
                        code,
                        kixel_net::stream::RefuseCode::UNROUTABLE
                            | kixel_net::stream::RefuseCode::UNAUTHORIZED
                    ),
                    "unexpected UDP refusal code {code:?}"
                );
                saw_refusal = true;
            }
            Err(error) => panic!("UDP scope refusal failed unexpectedly: {error}"),
        }
        tokio::task::yield_now().await;
    }
    assert!(saw_refusal, "UDP scope refusal did not return a refusal");
}

async fn expect_reset(bind: std::net::SocketAddr) {
    // The RST can arrive before the client observes connect completion.
    let result = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::net::TcpStream::connect(bind)
            .await?
            .read(&mut [0])
            .await
    })
    .await
    .expect("reset timeout");
    assert_eq!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
}

async fn wait_for_peer(node: &RunningNode) {
    let mut peers = node.peers.clone();
    kio::clock::timeout(Duration::from_secs(10), async move {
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
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial test tunnel");
    let incoming = acceptor.accept().await;
    let (far_send, far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let dial_recv = answer.accepted().await.expect("accept test tunnel");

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
    dial_user
        .write_all(&payload)
        .await
        .expect("write large payload");
    dial_user.shutdown().await.expect("half-close request");
    let mut received = vec![0; payload.len()];
    target_user
        .read_exact(&mut received)
        .await
        .expect("read large payload");
    assert_eq!(received, payload);
    let mut eof = Vec::new();
    target_user
        .read_to_end(&mut eof)
        .await
        .expect("read request EOF");
    assert!(eof.is_empty());
    target_user
        .write_all(response)
        .await
        .expect("write response");
    target_user.shutdown().await.expect("half-close response");
    let mut got = vec![0; response.len()];
    dial_user.read_exact(&mut got).await.expect("read response");
    assert_eq!(got, response);

    left.await.expect("dial bridge task");
    right.await.expect("expose bridge task");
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
        permits: Arc::new(tokio::sync::Semaphore::new(1)),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| crate::run_expose(runtime, workers).await,
    ));

    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial refused target");
    let mut answer = dialed.answer;
    assert_eq!(
        answer.accepted().await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    task.abort();

    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-reset").expect("reset path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim reset path");
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial reset tunnel");
    let incoming = acceptor.accept().await;
    let (mut far_send, _far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let mut recv = answer.accepted().await.expect("accept reset tunnel");
    far_send.reset(7);
    let error = recv
        .read_chunk(16)
        .await
        .expect_err("remote reset must reach dialer");
    assert!(matches!(error, kixel_net::stream::Error::Reset(_)));
}

#[tokio::test]
async fn tcp_proxy_refuses_connections_over_the_mapping_limit() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-capacity").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut targets = Vec::with_capacity(crate::PROXY_MAX_CONNECTIONS);
        for _ in 0..crate::PROXY_MAX_CONNECTIONS {
            targets.push(target_listener.accept().await.expect("accept target").0);
        }
        std::future::pending::<()>().await;
        #[allow(unreachable_code)]
        targets
    });
    let runtime = crate::ExposeRuntime {
        acceptor,
        target: target_addr.to_string(),
        permits: Arc::new(tokio::sync::Semaphore::new(crate::PROXY_MAX_CONNECTIONS)),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| crate::run_expose(runtime, workers).await,
    ));

    let mut held = Vec::with_capacity(crate::PROXY_MAX_CONNECTIONS);
    for _ in 0..crate::PROXY_MAX_CONNECTIONS {
        let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
            .await
            .expect("dial capacity tunnel");
        let mut answer = dialed.answer;
        let recv = answer.accepted().await.expect("capacity tunnel accepted");
        held.push((dialed.send, recv));
    }
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial over-capacity tunnel");
    let mut answer = dialed.answer;
    let error = answer
        .accepted()
        .await
        .expect_err("over-capacity tunnel must be refused");
    assert_eq!(
        error,
        kixel_net::stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    drop(held);
    task.abort();
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_two_mtls_kixel_nodes() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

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

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, path).await;

    let mut client = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(bind_addr),
    )
    .await
    .expect("dial listener timeout")
    .expect("connect dial listener");
    client
        .write_all(&payload)
        .await
        .expect("write proxy payload");
    client.shutdown().await.expect("half-close proxy request");
    let mut got = vec![0; response.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
        .await
        .expect("proxy response timeout")
        .expect("read proxy response");
    assert_eq!(got, response);
    target_task.await.expect("target task");

    stop_node(edge).await;
    tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp-refuse";
    let ready_path = "tcp-ready";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_task = target_hits.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let _ = target_listener.accept().await;
            target_hits_task.fetch_add(1, Ordering::Relaxed);
        }
    });
    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: ready_path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "edge",
        &edge_identity.hash,
        ready_path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        accept: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, ready_path).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while target_hits.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ready target connection timeout");
    let ready_hits = target_hits.load(Ordering::Relaxed);
    wait_for_refused_tunnel(&edge, path).await;

    expect_reset(bind_addr).await;
    assert_eq!(
        target_hits.load(Ordering::Relaxed),
        ready_hits,
        "refused peer reached target"
    );

    stop_node(edge).await;
    stop_node(local).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp-default-scope";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (target_hit, target_seen) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let _ = target_listener.accept().await;
        let _ = target_hit.send(());
    });
    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    edge_cli
        .peers
        .push(inbound_tunnel_endpoint("local", &local_identity.hash, path));
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];

    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", edge.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(edge_identity.hash.clone())],
        ..Default::default()
    });
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;
    wait_for_peer(&local).await;
    wait_for_refused_tunnel(&edge, path).await;

    expect_reset(bind_addr).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target_seen)
            .await
            .is_err(),
        "default outbound scope reached target"
    );

    stop_node(local).await;
    stop_node(edge).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_an_embedded_kixel_relay_hop() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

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

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let middle_identity = mesh.nodes.get("upstream").expect("middle identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "middle",
        &middle_identity.hash,
        path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut middle_cli = node_cli(middle_identity, &mesh, &auth_key);
    middle_cli.kixel = Some(true);
    middle_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    middle_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let middle = start_node(middle_cli.resolve().expect("resolve relay hop")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", middle.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(middle_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&middle).await;
    wait_for_tunnel(&middle, path).await;
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, path).await;

    let mut client = tokio::net::TcpStream::connect(bind_addr)
        .await
        .expect("connect dial listener");
    client.write_all(payload).await.expect("write payload");
    client.shutdown().await.expect("half-close request");
    let mut got = vec![0; response.len()];
    client.read_exact(&mut got).await.expect("read response");
    assert_eq!(got, response);
    target_task.await.expect("target task");

    stop_node(edge).await;
    stop_node(middle).await;
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_two_mtls_kixel_nodes() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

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

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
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
    let (size, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    let (size, _) = tokio::time::timeout(
        Duration::from_secs(10),
        other_client.recv_from(&mut received),
    )
    .await
    .expect("second UDP proxy response timeout")
    .expect("receive second UDP proxy response");
    assert_eq!(&received[..size], other_payload);

    target_task.await.expect("target task");
    stop_node(edge).await;
    tokio::net::UdpSocket::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_an_embedded_kixel_relay_hop() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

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

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let middle_identity = mesh.nodes.get("upstream").expect("middle identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "middle",
        &middle_identity.hash,
        path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut middle_cli = node_cli(middle_identity, &mesh, &auth_key);
    middle_cli.kixel = Some(true);
    middle_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    middle_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let middle = start_node(middle_cli.resolve().expect("resolve relay hop")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", middle.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(middle_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&middle).await;
    wait_for_flow(&middle, path).await;
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    let payload = b"udp across embedded relay";
    client
        .send_to(payload, bind_addr)
        .await
        .expect("send UDP proxy packet");
    let mut received = [0_u8; 128];
    let (size, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    target_task.await.expect("target task");

    stop_node(edge).await;
    stop_node(middle).await;
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp-refuse-inbound";
    let ready_path = "udp-ready-inbound";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_task = target_hits.clone();
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        loop {
            let (size, source) = target
                .recv_from(&mut packet)
                .await
                .expect("receive target packet");
            target_hits_task.fetch_add(1, Ordering::Relaxed);
            target
                .send_to(&packet[..size], source)
                .await
                .expect("echo target packet");
        }
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    for path in [path, ready_path] {
        local_cli.expose.push(crate::config::ExposeMappingFile {
            protocol: None,
            path: path.into(),
            target: format!("udp://{target_addr}"),
        });
    }
    local_cli.peers.push(inbound_tunnel_endpoint(
        "edge",
        &edge_identity.hash,
        ready_path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        accept: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, ready_path).await;
    wait_for_refused_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    client
        .send_to(b"must be refused", bind_addr)
        .await
        .expect("send refused UDP packet");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        target_hits.load(Ordering::Relaxed),
        0,
        "refused UDP reached target"
    );

    stop_node(edge).await;
    stop_node(local).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp-default-scope";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let (target_hit, target_seen) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        let (_, source) = target
            .recv_from(&mut packet)
            .await
            .expect("receive target packet");
        let _ = target.send_to(&packet, source).await;
        let _ = target_hit.send(());
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    edge_cli
        .peers
        .push(inbound_tunnel_endpoint("local", &local_identity.hash, path));
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];

    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", edge.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(edge_identity.hash.clone())],
        ..Default::default()
    });
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;
    wait_for_peer(&local).await;
    wait_for_refused_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    client
        .send_to(b"must be refused", bind_addr)
        .await
        .expect("send refused UDP packet");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target_seen)
            .await
            .is_err(),
        "default outbound scope reached target"
    );

    stop_node(local).await;
    stop_node(edge).await;
    target_task.abort();
}

fn proxy_cli(dir: &Path) -> crate::Cli {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let mesh = mesh_files(dir);
    let auth_key = dir.join("auth.jwk");
    SigningKey::generate(Algorithm::EdDSA, None)
        .unwrap()
        .verifying()
        .unwrap()
        .to_file(&auth_key)
        .unwrap();
    node_cli(&mesh.nodes["local"], &mesh, &auth_key)
}

#[tokio::test]
async fn proxy_tcp_resets_refused_answers_and_over_capacity_clients() {
    let dir = tempfile::tempdir().unwrap();
    let mut cli = proxy_cli(dir.path());
    cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: "held".into(),
        bind: "127.0.0.1:0".into(),
    });
    let node = start_node(cli.resolve().unwrap()).await;
    let addr = node.bound[0];
    let acceptor = node
        .tunnels
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("held").unwrap()))
        .unwrap();
    tokio::join!(expect_reset(addr), async {
        acceptor.accept().await.refuse(stream::RefuseCode::REFUSED);
    });
    let mut pending = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _unanswered = acceptor.accept().await;
    let mut held = Vec::new();
    for _ in 1..crate::PROXY_MAX_CONNECTIONS {
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        held.push((client, acceptor.accept().await.accept()));
    }
    expect_reset(addr).await;
    let (client, (send, _)) = &mut held[0];
    assert_eq!(send.write(b"partial").await.unwrap(), 7);
    let mut data = [0; 7];
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"partial");
    stop_node(node).await;
    for client in held
        .iter_mut()
        .map(|(client, _)| client)
        .chain([&mut pending])
    {
        assert_eq!(
            client.read(&mut [0]).await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .expect("shutdown with live tunnels");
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

#[tokio::test]
async fn proxy_udp_refuses_unsupported_protocol_failed_setup_and_excess_flows() {
    let dir = tempfile::tempdir().unwrap();
    let mut cli = proxy_cli(dir.path());
    let service = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: "limit".into(),
        target: format!("udp://{}", service.local_addr().unwrap()),
    });
    cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: "invalid".into(),
        target: "udp://localhost:53".into(),
    });
    let mut config = cli.resolve().unwrap();
    // Inject a deterministic resolver failure after upfront HOST:PORT validation.
    config.proxy.expose[1].target = "bad-address".into();
    let node = start_node(config).await;
    assert_eq!(
        dial_flow(&node, "limit", "ip").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::UNSUPPORTED_PROTOCOL)
    );
    assert_eq!(
        dial_flow(&node, "invalid", "udp").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    let mut held = Vec::new();
    for _ in 0..crate::udp::UDP_MAX_SESSIONS {
        held.push(dial_flow(&node, "limit", "udp").await.unwrap());
    }
    assert_eq!(
        dial_flow(&node, "limit", "udp").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    stop_node(node).await;
    for flow in held {
        assert!(
            kio::wait(|waiter| flow.poll_recv(waiter))
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn proxy_fatal_error_or_panic_stops_node_and_releases_listeners() {
    for panic in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cli = proxy_cli(dir.path());
        cli.dial.push(crate::config::DialMappingFile {
            protocol: None,
            path: "fatal".into(),
            bind: "udp://127.0.0.1:0".into(),
        });
        let config = cli.resolve().unwrap();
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
