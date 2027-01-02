//! End-to-end tests for headless static nodes (no public client listener).

use std::{net::SocketAddr, time::Duration};

use kixel_net::{Path as KixelPath, stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Fixture, TEST_TIMEOUT, within};
use crate::{CertificateHash, Endpoint, PrefixInput};

struct HeadlessNode {
    bound: Vec<SocketAddr>,
    quic: Option<SocketAddr>,
    tcp: Option<SocketAddr>,
    cluster: Option<SocketAddr>,
    workers: moq_relay::runtime::Workers,
    trigger: moq_relay::shutdown::Trigger,
    relay: tokio::task::JoinHandle<anyhow::Result<()>>,
    peers: moq_relay::cluster::Peers,
    tunnels: Option<moq_relay::kixel::Tunnels>,
    flows: Option<moq_relay::kixel::Flows>,
}

async fn start_headless(config: crate::NodeConfig) -> HeadlessNode {
    let (builder, cluster_trigger) = crate::build_relay(config.relay);
    let relay = builder.load().await.expect("load headless kixel relay");
    let ready = relay.ready();
    let quic = relay.quic_addr();
    let tcp = relay.tcp_addr();
    let cluster = relay.cluster_addr();
    let workers = relay.config().runtime.workers;
    let trigger = relay.shutdown_trigger().clone();
    let peers = relay.cluster().peers();
    let tunnels = relay
        .cluster()
        .kixel()
        .map(moq_relay::kixel::Kixel::tunnels);
    let flows = relay.cluster().kixel().map(moq_relay::kixel::Kixel::flows);
    let proxies = crate::spawn_proxies(&config.proxy, &relay)
        .await
        .expect("start headless proxies");
    let bound = proxies.bound.clone();
    let relay_task = tokio::spawn(crate::run_node(
        relay,
        cluster_trigger,
        config.policy,
        proxies,
    ));
    ready.wait().await.expect("headless relay ready");
    HeadlessNode {
        bound,
        quic,
        tcp,
        cluster,
        workers,
        trigger,
        relay: relay_task,
        peers,
        tunnels,
        flows,
    }
}

async fn stop_headless(node: HeadlessNode) {
    node.trigger.start();
    within("headless relay shutdown", node.relay)
        .await
        .expect("headless relay task")
        .expect("headless relay exit");
}

async fn wait_for_peer(node: &HeadlessNode) {
    let mut peers = node.peers.clone();
    within("headless peer connect", async move {
        loop {
            let snapshot = kio::wait(|waiter| peers.poll_changed(waiter))
                .await
                .expect("peer snapshot");
            if snapshot
                .peers
                .iter()
                .any(|peer| !peer.connections.is_empty())
            {
                return;
            }
        }
    })
    .await;
}

const POLL_INTERVAL: Duration = Duration::from_millis(10);

async fn wait_for_tunnel(node: &HeadlessNode, path: &str) {
    within("headless tunnel route", async {
        loop {
            let dial = stream::Dial::new(KixelPath::new(path).unwrap());
            match node.tunnels.as_ref().unwrap().dial(dial, None).await {
                Ok(mut dialed) => {
                    dialed
                        .answer
                        .accepted()
                        .await
                        .expect("readiness tunnel accepted");
                    return;
                }
                Err(stream::Error::Refused(_)) => tokio::time::sleep(POLL_INTERVAL).await,
                Err(error) => panic!("readiness tunnel failed: {error}"),
            }
        }
    })
    .await;
}

async fn wait_for_flow(node: &HeadlessNode, path: &str) {
    within("headless flow route", async {
        loop {
            let dial = stream::Dial::new(KixelPath::new(path).unwrap()).with_protocol("udp");
            let result = match node.flows.as_ref().unwrap().dial(dial, None).await {
                Ok(mut dialing) => kio::wait(|waiter| dialing.poll_accepted(waiter)).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(_) => return,
                Err(stream::Error::Refused(_)) => tokio::time::sleep(POLL_INTERVAL).await,
                Err(error) => panic!("readiness flow failed: {error}"),
            }
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_static_nodes_proxy_tcp_and_udp_without_public_listener() {
    let fixture = Fixture::new();

    // Real TCP target.
    let tcp_target = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP target");
    let tcp_target_addr = tcp_target.local_addr().expect("TCP target addr");
    let payload = vec![0x42; 256 * 1024];
    let response = b"headless tcp ok".to_vec();
    let expected_payload = payload.clone();
    let expected_response = response.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp_target.accept().await.expect("accept TCP target");
            let mut received = Vec::new();
            if stream.read_to_end(&mut received).await.is_err() || received.is_empty() {
                continue;
            }
            assert_eq!(received, expected_payload);
            stream
                .write_all(&expected_response)
                .await
                .expect("write TCP target response");
            stream.shutdown().await.expect("half-close TCP target");
            break;
        }
    });

    // Real UDP target echoing two clients.
    let udp_target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let udp_target_addr = udp_target.local_addr().expect("UDP target addr");
    let udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        for _ in 0..2 {
            let (size, source) = udp_target.recv_from(&mut buf).await.expect("recv UDP");
            udp_target
                .send_to(&buf[..size], source)
                .await
                .expect("echo UDP");
        }
    });

    // Node 1: cluster-only headless node (no --listen, no --listen-cert/key).
    // Resolve directly via Cli::resolve() without overriding runtime.workers so
    // Workers::Auto settles to Workers::Shared automatically.
    let local_id = fixture.identity("local");
    let edge_id = fixture.identity("edge");
    let scope = PrefixInput::Many(vec!["svc-tcp".into(), "svc-udp".into()]);
    let local_cli = crate::Cli {
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec![fixture.mesh.root.clone()],
        peer_cert: Some(local_id.cert.clone()),
        peer_key: Some(local_id.key.clone()),
        peers: vec![Endpoint {
            id: Some("edge".into()),
            cert_hashes: vec![CertificateHash::Text(edge_id.hash.clone())],
            dial: scope.clone(),
            accept: scope.clone(),
            ..Default::default()
        }],
        expose: vec![
            crate::config::ExposeMappingFile {
                protocol: None,
                path: "svc-tcp".into(),
                target: tcp_target_addr.to_string(),
            },
            crate::config::ExposeMappingFile {
                protocol: None,
                path: "svc-udp".into(),
                target: format!("udp://{udp_target_addr}"),
            },
        ],
        ..Default::default()
    };
    let local_cfg = local_cli.resolve().expect("resolve cluster-only headless");
    assert_eq!(local_cfg.relay.listen.config.enabled, Some(false));
    let local = start_headless(local_cfg).await;
    assert_eq!(local.quic, None);
    assert_eq!(local.tcp, None);
    assert_eq!(local.workers, moq_relay::runtime::Workers::Shared);
    let local_cluster = local.cluster.expect("cluster listener bound");

    // Node 2: outbound-only headless proxy sidecar (no --listen AND no --cluster-listen).
    let edge_cli = crate::Cli {
        mesh_ca: vec![fixture.mesh.root.clone()],
        peer_cert: Some(edge_id.cert.clone()),
        peer_key: Some(edge_id.key.clone()),
        peers: vec![Endpoint {
            url: Some(format!("moql://localhost:{}/", local_cluster.port())),
            cert_hashes: vec![CertificateHash::Text(local_id.hash.clone())],
            dial: scope.clone(),
            accept: scope,
            ..Default::default()
        }],
        dial: vec![
            crate::config::DialMappingFile {
                protocol: None,
                path: "svc-tcp".into(),
                bind: "127.0.0.1:0".into(),
            },
            crate::config::DialMappingFile {
                protocol: None,
                path: "svc-udp".into(),
                bind: "udp://127.0.0.1:0".into(),
            },
        ],
        ..Default::default()
    };
    let edge_cfg = edge_cli.resolve().expect("resolve outbound-only headless");
    assert_eq!(edge_cfg.relay.listen.config.enabled, Some(false));
    let edge = start_headless(edge_cfg).await;
    assert_eq!(edge.quic, None);
    assert_eq!(edge.tcp, None);
    assert_eq!(edge.cluster, None);
    assert_eq!(edge.workers, moq_relay::runtime::Workers::Shared);
    let tcp_bind = edge.bound[0];
    let udp_bind = edge.bound[1];

    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, "svc-tcp").await;
    wait_for_flow(&edge, "svc-udp").await;

    // Exercise TCP proxying.
    let mut tcp_client =
        tokio::time::timeout(TEST_TIMEOUT, tokio::net::TcpStream::connect(tcp_bind))
            .await
            .expect("TCP dial timeout")
            .expect("TCP dial connect");
    within("headless TCP write", tcp_client.write_all(&payload))
        .await
        .expect("write TCP payload");
    within("headless TCP half-close", tcp_client.shutdown())
        .await
        .expect("half-close TCP");
    let mut got = vec![0; response.len()];
    within("headless TCP read", tcp_client.read_exact(&mut got))
        .await
        .expect("read TCP response");
    assert_eq!(got, response);
    within("TCP target task", tcp_task)
        .await
        .expect("TCP target task");

    // Exercise UDP proxying with two isolated clients.
    let udp_a = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client A");
    let udp_b = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client B");
    udp_a
        .send_to(b"headless-udp-a", udp_bind)
        .await
        .expect("send UDP A");
    udp_b
        .send_to(b"headless-udp-b", udp_bind)
        .await
        .expect("send UDP B");
    let mut buf = [0_u8; 128];
    let (size, _) = tokio::time::timeout(TEST_TIMEOUT, udp_a.recv_from(&mut buf))
        .await
        .expect("UDP A timeout")
        .expect("recv UDP A");
    assert_eq!(&buf[..size], b"headless-udp-a");
    let (size, _) = tokio::time::timeout(TEST_TIMEOUT, udp_b.recv_from(&mut buf))
        .await
        .expect("UDP B timeout")
        .expect("recv UDP B");
    assert_eq!(&buf[..size], b"headless-udp-b");
    within("UDP target task", udp_task)
        .await
        .expect("UDP target task");

    // Clean shutdown releases both dial ports and drains both nodes.
    stop_headless(edge).await;
    tokio::net::TcpListener::bind(tcp_bind)
        .await
        .expect("TCP dial port released");
    tokio::net::UdpSocket::bind(udp_bind)
        .await
        .expect("UDP dial port released");
    stop_headless(local).await;
}
