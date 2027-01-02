//! Headless `--control` lifecycle tests with `relay.quic_addr() == None`.

use super::*;

async fn udp_echo_server() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((size, source)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..size], source).await.is_err() {
                break;
            }
        }
    });
    addr
}

async fn wait_for_udp_route(node: &Node, path: &str) {
    let flows = node.live.cluster.kixel().unwrap().flows();
    timeout(WAIT, async {
        loop {
            let dial = kixel_net::stream::Dial::new(kixel_net::Path::new(path).unwrap())
                .with_protocol("udp");
            let result = match flows.dial(dial, None).await {
                Ok(mut dialing) => kio::wait(|waiter| dialing.poll_accepted(waiter)).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(_) => return,
                Err(kixel_net::stream::Error::Refused(_)) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("readiness UDP flow failed: {error}"),
            }
        }
    })
    .await
    .expect("headless control UDP route timed out");
}

async fn udp_roundtrip(node: &Node, path: &str, bind: SocketAddr, payload: &[u8]) {
    wait_for_udp_route(node, path).await;
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(payload, bind).await.unwrap();
    let mut buf = [0_u8; 256];
    let (size, _) = timeout(WAIT, client.recv_from(&mut buf))
        .await
        .expect("headless control UDP proxy timed out")
        .expect("UDP proxy client failed");
    assert_eq!(&buf[..size], payload);
}

impl Panel {
    /// Remove the default public `[listen]` block from `node.toml` so the
    /// node runs headless without any public listener or public TLS.
    fn headless(&self, extra_toml: &str) {
        fs::write(self.dir.path().join("node.toml"), extra_toml).unwrap();
    }
}

#[tokio::test]
async fn headless_control_proxies_rebuilds_and_drains_without_public_listener() {
    tokio::task::LocalSet::new()
        .run_until(headless_lifecycle())
        .await;
}

async fn headless_lifecycle() {
    let mesh = Mesh::new();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(mesh.clone(), "client", false).await;

    // Give the server a headless TOML with cluster timeout, version, and
    // stateless reset secret so we prove revoking every mesh CA rebuilds
    // cleanly when `listen.enabled = false` and `cluster.listen` is dropped.
    let reset_secret = server.dir.path().join("reset.key");
    fs::write(&reset_secret, "11".repeat(32)).unwrap();
    server.headless(&format!(
        "[listen]\nenabled = false\ntimeout = \"15s\"\nversion = [\"moq-lite-07\"]\n[listen.reset]\nsecret = {:?}\n",
        reset_secret.display()
    ));
    // Client uses a completely empty TOML (implicit headless mode).
    client.headless("");

    let tcp_target = echo_server().await;
    let udp_target = udp_echo_server().await;
    let tcp_bind = unused(Ipv4Addr::LOCALHOST.into());
    let udp_bind = unused(Ipv4Addr::LOCALHOST.into());

    let mut serving = server
        .start(&[
            "--expose",
            &format!("tcp={tcp_target}"),
            "--expose",
            &format!("udp=udp://{udp_target}"),
        ])
        .await;
    let server_cert = server.certificate().await;
    assert_eq!(serving.live.public, None);
    assert_eq!(serving.live.tcp, None);
    assert_eq!(serving.live.cluster_addr, Some(server.addr));

    let mut dialing = client
        .start(&[
            "--dial",
            &format!("{tcp_bind}=tcp"),
            "--dial",
            &format!("udp://{udp_bind}=udp"),
        ])
        .await;
    let client_cert = client.certificate().await;
    assert_eq!(dialing.live.public, None);
    assert_eq!(dialing.live.tcp, None);
    assert_eq!(dialing.live.cluster_addr, Some(client.addr));
    assert_eq!(dialing.live.bound, vec![tcp_bind, udp_bind]);

    // Update snapshots live to link the two headless control nodes (one directed
    // link from dialing -> serving, matching `renewal` and `control_lifecycle`).
    let unused_inbound = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
    let mut inbound = client.peer(&client_cert);
    inbound["url"] = json!(format!("https://{}", unused_inbound.local_addr().unwrap()));
    inbound["dial"] = json!(["tcp", "udp"]);
    inbound["accept"] = json!(["tcp", "udp"]);
    server.snapshot["peers"] = json!([inbound]);
    server.apply(&mut serving).await;

    let mut outbound = server.peer(&server_cert);
    outbound["dial"] = json!(["tcp", "udp"]);
    outbound["accept"] = json!(["tcp", "udp"]);
    client.snapshot["peers"] = json!([outbound]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;

    // Exercise both TCP and UDP proxying across headless control nodes.
    let mut stream = traffic(&dialing, tcp_bind).await;
    echo(&mut stream).await;
    drop(stream);
    udp_roundtrip(&dialing, "udp", udp_bind, b"headless-control-udp-1").await;

    // Toggle `kixel` false -> true and verify graceful generation rebuilds
    // keep `relay.quic_addr() == None` and release/rebind proxy ports.
    let old_id = dialing.live.cluster.id();
    client.snapshot["kixel"] = json!(false);
    client.apply(&mut dialing).await;
    assert_ne!(dialing.live.cluster.id(), old_id);
    assert_eq!(dialing.live.public, None);
    assert_eq!(dialing.live.tcp, None);
    assert_eq!(dialing.live.cluster_addr, Some(client.addr));
    assert!(dialing.live.cluster.kixel().is_none());
    assert!(dialing.live.bound.is_empty());
    TcpListener::bind(tcp_bind).await.unwrap();
    UdpSocket::bind(udp_bind).unwrap();

    let off_id = dialing.live.cluster.id();
    client.snapshot["kixel"] = json!(true);
    client.apply(&mut dialing).await;
    assert_ne!(dialing.live.cluster.id(), off_id);
    assert_eq!(dialing.live.public, None);
    assert_eq!(dialing.live.tcp, None);
    assert_eq!(dialing.live.cluster_addr, Some(client.addr));
    assert!(dialing.live.cluster.kixel().is_some());
    assert_eq!(dialing.live.bound, vec![tcp_bind, udp_bind]);
    dialing.links(1).await;

    let mut stream = traffic(&dialing, tcp_bind).await;
    echo(&mut stream).await;
    drop(stream);
    udp_roundtrip(&dialing, "udp", udp_bind, b"headless-control-udp-2").await;

    // Revoking every CA in `mesh_ca` on a headless node with
    // `listen.reset.secret` drops `cluster.listen` for that generation without
    // crashing, and unrevoking it recovers mesh connectivity and proxying.
    // Pause CSR issuance during this check so `serving` keeps `server_cert`
    // deterministically across loaded hosts.
    server.status.set([503]);
    let before_ca_drop = serving.live.cluster.id();
    server.snapshot["revoked_certs"] = json!([fingerprint(&mesh.root)]);
    server.apply(&mut serving).await;
    assert_ne!(serving.live.cluster.id(), before_ca_drop);
    assert_eq!(serving.live.public, None);
    assert_eq!(serving.live.cluster_addr, None);

    let after_ca_drop = serving.live.cluster.id();
    server.snapshot["revoked_certs"] = json!([]);
    server.apply(&mut serving).await;
    assert_ne!(serving.live.cluster.id(), after_ca_drop);
    assert_eq!(serving.live.public, None);
    assert_eq!(serving.live.cluster_addr, Some(server.addr));
    dialing.links(1).await;

    let mut stream = traffic(&dialing, tcp_bind).await;
    echo(&mut stream).await;
    drop(stream);

    // Clean drain and exit with `relay.quic_addr() == None`.
    dialing.stop().await;
    TcpListener::bind(tcp_bind).await.unwrap();
    UdpSocket::bind(udp_bind).unwrap();
    serving.stop().await;
}

#[tokio::test]
async fn headless_control_restarts_from_cached_state_without_public_listener() {
    tokio::task::LocalSet::new()
        .run_until(headless_cached_restart())
        .await;
}

async fn headless_cached_restart() {
    let mesh = Mesh::new();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(mesh, "client", false).await;
    server.headless("");
    client.headless("");

    let tcp_target = echo_server().await;
    let udp_target = udp_echo_server().await;
    let tcp_bind = unused(Ipv4Addr::LOCALHOST.into());
    let udp_bind = unused(Ipv4Addr::LOCALHOST.into());

    let mut serving = server
        .start(&[
            "--expose",
            &format!("tcp={tcp_target}"),
            "--expose",
            &format!("udp=udp://{udp_target}"),
        ])
        .await;
    let server_cert = server.certificate().await;

    let mut dialing = client
        .start(&[
            "--dial",
            &format!("{tcp_bind}=tcp"),
            "--dial",
            &format!("udp://{udp_bind}=udp"),
        ])
        .await;
    let client_cert = client.certificate().await;

    let unused_inbound = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
    let mut inbound = client.peer(&client_cert);
    inbound["url"] = json!(format!("https://{}", unused_inbound.local_addr().unwrap()));
    inbound["dial"] = json!(["tcp", "udp"]);
    inbound["accept"] = json!(["tcp", "udp"]);
    server.snapshot["peers"] = json!([inbound]);
    server.apply(&mut serving).await;

    let mut outbound = server.peer(&server_cert);
    outbound["dial"] = json!(["tcp", "udp"]);
    outbound["accept"] = json!(["tcp", "udp"]);
    client.snapshot["peers"] = json!([outbound]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;

    let mut stream = traffic(&dialing, tcp_bind).await;
    echo(&mut stream).await;
    drop(stream);
    udp_roundtrip(&dialing, "udp", udp_bind, b"headless-online").await;

    // Stop the dialing node and shut down its control panel so restart must
    // use the cached identity and snapshot while remaining headless.
    dialing.stop().await;
    client.server.abort();
    let _ = (&mut client.server).await;

    let offline = client
        .start(&[
            "--dial",
            &format!("{tcp_bind}=tcp"),
            "--dial",
            &format!("udp://{udp_bind}=udp"),
        ])
        .await;
    assert_eq!(offline.live.public, None);
    assert_eq!(offline.live.tcp, None);
    assert_eq!(offline.live.cluster_addr, Some(client.addr));
    offline.links(1).await;

    let mut stream = traffic(&offline, tcp_bind).await;
    echo(&mut stream).await;
    drop(stream);
    udp_roundtrip(&offline, "udp", udp_bind, b"headless-offline-cached").await;

    offline.stop().await;
    serving.stop().await;
}
