//! End-to-end real-node tests for upstream priority, standby failover,
//! wire implementation tokens, and two-phase relay shutdown.

use std::time::Duration;

use moq_auth::{Claims, Prefix, SigningKey};
use moq_net::{
    Timescale, Timestamp,
    frame::Frame,
    origin::RouteKind,
    stats::{Registry, Role},
    track::{Info, Range, Start, Subscription},
};

use super::{Fixture, finish_group, start_node, stop_node, tenant_client, within};
use crate::test::resolve;

fn inbound_peer(id: &str, hash: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: None,
        id: Some(id.into()),
        root: Some("tenant-a".into()),
        cert_hashes: vec![crate::CertificateHash::Text(hash.into())],
        ..Default::default()
    }
}

fn outbound_peer(addr: std::net::SocketAddr, hash: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", addr.port())),
        root: Some("tenant-a".into()),
        cert_hashes: vec![crate::CertificateHash::Text(hash.into())],
        ..Default::default()
    }
}

fn tenant_jwt(signing: &SigningKey) -> String {
    signing
        .sign(
            &Claims::default()
                .with_root("tenant-a")
                .with_publish(["cam".parse::<Prefix>().expect("cam prefix")])
                .with_subscribe(["cam".parse::<Prefix>().expect("cam prefix")]),
        )
        .expect("sign tenant JWT")
        .to_string()
}

fn publish_origin_track(
    origin: &moq_net::origin::Producer,
    path: &str,
    max_age: Option<Duration>,
) -> (moq_net::origin::Route, moq_net::track::Producer) {
    let route = origin
        .route(path, Default::default())
        .expect("publish origin route");
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(Timescale::MILLI)
                .with_max_age(max_age),
        )
        .expect("create video track");
    (route, track)
}

fn append_frame(track: &moq_net::track::Producer, millis: u64, payload: &[u8]) {
    let group = track
        .append_group(Frame::new(
            Timestamp::from_millis(millis).expect("timestamp"),
            payload,
        ))
        .expect("append group");
    finish_group(group);
}

fn publisher_bytes(registry: &Registry) -> u64 {
    registry
        .snapshot()
        .traffic()
        .into_iter()
        .filter(|(_, role, _)| *role == Role::Publisher)
        .map(|(_, _, traffic)| traffic.bytes)
        .sum()
}

fn publisher_subscriptions(registry: &Registry) -> u64 {
    registry
        .snapshot()
        .traffic()
        .into_iter()
        .filter(|(_, role, _)| *role == Role::Publisher)
        .map(|(_, _, traffic)| traffic.subscriptions_started)
        .sum()
}

async fn start_node_with_stats(config: crate::NodeConfig, stats: Registry) -> super::RunningNode {
    let (builder, cluster_trigger) = crate::build_relay(config.relay);
    let relay = builder
        .with_stats(stats)
        .load()
        .await
        .expect("load kixel relay with stats");
    let ready = relay.ready();
    let auth = relay.auth().clone();
    let origin = relay.cluster().origin.clone();
    let public = relay.quic_addr().expect("public listener");
    let cluster = relay.cluster_addr().expect("cluster listener");
    let trigger = relay.shutdown_trigger().clone();
    let shutdown = relay.shutdown().clone();
    let peers = relay.cluster().peers();
    let tunnels = relay
        .cluster()
        .kixel()
        .map(moq_relay::kixel::Kixel::tunnels);
    let flows = relay.cluster().kixel().map(moq_relay::kixel::Kixel::flows);
    let push = relay.cluster().kixel().map(moq_relay::kixel::Kixel::push);
    let proxies = crate::spawn_proxies(&config.proxy, &relay)
        .await
        .expect("start proxies");
    let udp_sessions = proxies.udp_sessions.clone();
    let bound = proxies.bound.clone();
    let policy = config.policy.clone();
    let relay_task = tokio::spawn(crate::run_node(
        relay,
        cluster_trigger,
        config.policy,
        proxies,
    ));
    ready.wait().await.expect("relay ready");
    super::RunningNode {
        udp_sessions,
        auth,
        policy,
        origin,
        public,
        cluster,
        trigger,
        shutdown,
        relay: relay_task,
        bound,
        peers,
        tunnels,
        flows,
        push,
    }
}

async fn connect_viewer(
    root: &std::path::Path,
    jwt: &str,
    public: std::net::SocketAddr,
    subscription: Option<Subscription>,
) -> anyhow::Result<(
    moq_tokio::Connection,
    moq_net::origin::Producer,
    moq_net::track::Subscriber,
)> {
    let origin = moq_tokio::origin::spawn();
    let client = tenant_client(root, jwt).with_subscriber(origin.clone());
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .expect("viewer URL");
    let session = within("viewer connect", async { client.connect(url).await }).await?;
    let broadcast = within("viewer request", origin.consume().request("cam", None)).await?;
    let subscriber = within(
        "viewer subscribe",
        broadcast
            .track("video")
            .expect("viewer video track")
            .subscribe(subscription),
    )
    .await?;
    Ok((session, origin, subscriber))
}

async fn read_next_payload(subscriber: &mut moq_net::track::Subscriber) -> Vec<u8> {
    let mut group = within("recv group", subscriber.recv_group())
        .await
        .expect("recv group")
        .expect("track open");
    let frame = within("read frame", group.read_frame())
        .await
        .expect("read frame")
        .expect("frame present");
    frame.payload.to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hop_lan_path_beats_direct_wan_upstream() {
    for standby in [true, false] {
        let fixture = Fixture::new();
        let jwt = tenant_jwt(&fixture.signing);
        let token_file = fixture.dir.path().join("upstream.jwt");
        std::fs::write(&token_file, &jwt).expect("write upstream token");

        // Upstream relay with stats enabled so we can verify zero media frames
        // cross the WAN link (and zero subscriptions at all when standby=false).
        let upstream_stats = Registry::new(Default::default());
        let upstream =
            start_node_with_stats(resolve(fixture.cli("upstream")), upstream_stats.clone()).await;

        // 3-hop local mTLS chain: A -> B -> C -> D (cost 3, priority 0).
        let mut d_cli = fixture.cli("d");
        d_cli
            .peers
            .push(inbound_peer("c", &fixture.identity("c").hash));
        let d = start_node(resolve(d_cli)).await;

        let mut c_cli = fixture.cli("c");
        c_cli
            .peers
            .push(inbound_peer("b", &fixture.identity("b").hash));
        c_cli
            .peers
            .push(outbound_peer(d.cluster, &fixture.identity("d").hash));
        let c = start_node(resolve(c_cli)).await;

        let mut b_cli = fixture.cli("b");
        b_cli
            .peers
            .push(inbound_peer("a", &fixture.identity("a").hash));
        b_cli
            .peers
            .push(outbound_peer(c.cluster, &fixture.identity("c").hash));
        let b = start_node(resolve(b_cli)).await;

        let config_path = fixture.dir.path().join(format!("a-{standby}.toml"));
        if !standby {
            std::fs::write(&config_path, "[cluster]\nstandby = false\n").expect("write toml");
        }
        let mut a_cli = fixture.cli("a");
        if !standby {
            a_cli.config = Some(config_path);
        }
        a_cli.token_file = Some(token_file);
        a_cli.upstreams.push(crate::Endpoint {
            url: Some(format!(
                "https://localhost:{}/tenant-a",
                upstream.public.port()
            )),
            ..Default::default()
        });
        a_cli
            .peers
            .push(outbound_peer(b.cluster, &fixture.identity("b").hash));
        let a_config = resolve(a_cli);
        assert_eq!(a_config.relay.cluster.standby, Some(standby));
        let a = start_node(a_config).await;

        let mut routes = a.origin.consume().routes();

        // Publish on Upstream first: A learns the direct 1-hop upstream route
        // (cost = UPSTREAM_COST = 2, priority = -1).
        let (_up_route, up_track) = publish_origin_track(&upstream.origin, "tenant-a/cam", None);
        let upstream_cost = within("upstream route on A", async {
            while let Some(event) = routes.next().await {
                if event.announce.prefix.as_str() == "tenant-a/cam"
                    && matches!(
                        event.kind,
                        RouteKind::Start | RouteKind::Update | RouteKind::Restart
                    )
                {
                    return Some(event.announce.route.cost().value());
                }
            }
            None
        })
        .await
        .expect("upstream route announced");
        assert_eq!(upstream_cost, crate::UPSTREAM_COST);

        // Publish on D: 3-hop LAN path (cost = 3 * LOCAL_COST = 3, priority = 0)
        // must replace the cheaper cost-2 priority-(-1) upstream route.
        let (_d_route, d_track) = publish_origin_track(&d.origin, "tenant-a/cam", None);
        let lan_cost = within("3-hop LAN route replaces upstream on A", async {
            while let Some(event) = routes.next().await {
                if event.announce.prefix.as_str() == "tenant-a/cam"
                    && matches!(
                        event.kind,
                        RouteKind::Start | RouteKind::Update | RouteKind::Restart
                    )
                    && event.announce.route.cost().value() == 3 * crate::LOCAL_COST
                {
                    return Some(event.announce.route.cost().value());
                }
            }
            None
        })
        .await
        .expect("3-hop LAN route did not beat cost-2 upstream");
        assert_eq!(lan_cost, 3);

        // Subscribe on A, then publish large media frames on Upstream and small
        // LAN frames on D. Viewer must get D's frames and zero media frames may
        // cross the upstream link.
        let (_viewer_conn, _viewer_origin, mut viewer) =
            connect_viewer(&fixture.mesh.root, &jwt, a.public, None)
                .await
                .expect("viewer connect to A");
        let wan_payload = vec![0xAB; 16 * 1024];
        for i in 1..=3 {
            append_frame(&up_track, i * 10, &wan_payload);
            append_frame(&d_track, i * 10, format!("lan-frame-{i}").as_bytes());
        }
        let received = read_next_payload(&mut viewer).await;
        assert!(
            received.starts_with(b"lan-frame-"),
            "expected 3-hop LAN frame, got {} bytes",
            received.len()
        );
        // Verify zero media frames crossed the upstream link.
        let up_bytes = publisher_bytes(&upstream_stats);
        if standby {
            assert!(
                up_bytes < wan_payload.len() as u64,
                "upstream carried media frames ({up_bytes} bytes >= {} bytes)",
                wan_payload.len()
            );
        } else {
            assert_eq!(
                publisher_subscriptions(&upstream_stats),
                0,
                "standby=false must open zero upstream subscriptions"
            );
            assert_eq!(
                up_bytes, 0,
                "standby=false must transfer zero bytes over upstream"
            );
        }

        drop(_viewer_conn);
        stop_node(a).await;
        stop_node(b).await;
        stop_node(c).await;
        stop_node(d).await;
        stop_node(upstream).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standby_failover_recovers_stalled_local_peer_and_opt_out_disables_it() {
    const BUDGET: Duration = Duration::from_millis(200);
    for standby_opt_out in [false, true] {
        let fixture = Fixture::new();
        let jwt = tenant_jwt(&fixture.signing);
        let token_file = fixture.dir.path().join("backup.jwt");
        std::fs::write(&token_file, &jwt).expect("write backup token");

        let mut primary_cli = fixture.cli("primary");
        primary_cli
            .peers
            .push(inbound_peer("edge", &fixture.identity("edge").hash));
        let primary = start_node(resolve(primary_cli)).await;
        let backup = start_node(resolve(fixture.cli("backup"))).await;

        let mut edge_cli = fixture.cli("edge");
        if standby_opt_out {
            let path = fixture.dir.path().join("standby-off.toml");
            std::fs::write(&path, "[cluster]\nstandby = false\n").expect("write opt-out toml");
            edge_cli.config = Some(path);
        }
        edge_cli.token_file = Some(token_file);
        edge_cli.peers.push(outbound_peer(
            primary.cluster,
            &fixture.identity("primary").hash,
        ));
        edge_cli.upstreams.push(crate::Endpoint {
            url: Some(format!(
                "https://localhost:{}/tenant-a",
                backup.public.port()
            )),
            ..Default::default()
        });
        let edge_config = resolve(edge_cli);
        assert_eq!(edge_config.relay.cluster.standby, Some(!standby_opt_out));
        let edge = start_node(edge_config).await;

        // Publish on backup first, then primary (priority 0 beats priority -1).
        let mut routes = edge.origin.consume().routes();
        let (_backup_route, backup_track) =
            publish_origin_track(&backup.origin, "tenant-a/cam", Some(BUDGET));
        within("backup route", async {
            while let Some(event) = routes.next().await {
                if event.announce.prefix.as_str() == "tenant-a/cam"
                    && matches!(
                        event.kind,
                        RouteKind::Start | RouteKind::Update | RouteKind::Restart
                    )
                {
                    return;
                }
            }
            panic!("origin closed");
        })
        .await;
        let (_primary_route, primary_track) =
            publish_origin_track(&primary.origin, "tenant-a/cam", Some(BUDGET));
        within("primary route", async {
            while let Some(event) = routes.next().await {
                if event.announce.prefix.as_str() == "tenant-a/cam"
                    && matches!(
                        event.kind,
                        RouteKind::Start | RouteKind::Update | RouteKind::Restart
                    )
                    && event.announce.route.cost().value() == crate::LOCAL_COST
                {
                    return;
                }
            }
            panic!("origin closed");
        })
        .await;

        let sub = Subscription::default().with_ranges([Range::from(Start::Live {
            min: None,
            max: Some(BUDGET),
        })]);
        // Use moq-lite-06 so the viewer's request is unpinned by publisher identity,
        // exercising edge's standby/rival judge across two independent kixel nodes
        // while `primary` stays connected and silent.
        let viewer_origin = moq_tokio::origin::spawn();
        let mut viewer_cfg = moq_tokio::connect::Config::default();
        viewer_cfg.bind = Some("127.0.0.1:0".parse().expect("loopback bind"));
        viewer_cfg.version = vec!["moq-lite-06".parse().expect("lite-06")];
        viewer_cfg.tls.root = vec![fixture.mesh.root.clone()];
        viewer_cfg.tls.system_roots = Some(false);
        let viewer_client = viewer_cfg
            .init(Default::default())
            .expect("init viewer client")
            .with_credentials(vec![jwt.parse().expect("JWT token")])
            .with_reconnect(false)
            .with_subscriber(viewer_origin.clone());
        let viewer_url: url::Url = format!("https://localhost:{}/tenant-a", edge.public.port())
            .parse()
            .expect("viewer URL");
        let viewer_conn = within("connect viewer", async {
            viewer_client.connect(viewer_url).await
        })
        .await
        .expect("connect viewer");
        let mut following = viewer_origin.consume().follow("cam", None).expect("follow");
        let first_broadcast = within("primary broadcast", following.available())
            .await
            .expect("follow primary")
            .expect("primary broadcast available");
        let mut viewer = within(
            "primary subscribe",
            first_broadcast
                .track("video")
                .expect("primary video track")
                .subscribe(Some(sub.clone())),
        )
        .await
        .expect("subscribe primary");

        // Primary delivers the initial frame; then primary stalls while staying connected.
        append_frame(&primary_track, 10, b"from-primary");
        assert_eq!(read_next_payload(&mut viewer).await, b"from-primary");

        // Backup keeps advancing past the 200ms staleness budget while primary stays open and silent.
        let backup_writer = tokio::spawn({
            let backup_track = backup_track.clone();
            async move {
                for step in 1u64..=60 {
                    append_frame(&backup_track, step * 50, b"from-backup");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        });

        if !standby_opt_out {
            // Standby/rival judge demotes stalled primary and switches followers to backup
            // even though primary's connection stays open.
            let next_broadcast = within("standby failover broadcast", async {
                loop {
                    if let Some(bc) = following.available().await.expect("follow failover") {
                        return bc;
                    }
                }
            })
            .await;
            let mut backup_sub = within(
                "backup subscribe",
                next_broadcast
                    .track("video")
                    .expect("backup video track")
                    .subscribe(Some(sub)),
            )
            .await
            .expect("subscribe backup");
            let payload = read_next_payload(&mut backup_sub).await;
            assert_eq!(
                payload, b"from-backup",
                "default standby must fail over to backup when primary stalls"
            );
        } else {
            let switched = kio::clock::timeout(BUDGET * 3, following.available()).await;
            assert!(
                switched.is_err(),
                "standby=false must not fail over while primary stays open"
            );
        }

        backup_writer.abort();
        drop(viewer);
        drop(viewer_conn);
        stop_node(edge).await;
        stop_node(primary).await;
        stop_node(backup).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_implementation_token_visible_to_clients_and_peers() {
    let fixture = Fixture::new();
    let jwt = tenant_jwt(&fixture.signing);
    let token_file = fixture.dir.path().join("upstream.jwt");
    std::fs::write(&token_file, &jwt).expect("write token");

    // Raw moq-relay upstream whose embedded admissions inspect the dialing kixel node's SETUP token.
    let mut raw_config = moq_relay::Config::default();
    raw_config.listen.config.bind = Some("127.0.0.1:0".parse().unwrap());
    raw_config.listen.config.tls.cert = vec![fixture.identity("upstream").public_cert.clone()];
    raw_config.listen.config.tls.key = vec![fixture.identity("upstream").public_key.clone()];
    let mut raw_upstream = moq_relay::Relay::load(raw_config)
        .await
        .expect("load raw upstream")
        .with_signals(false);
    let upstream_addr = raw_upstream.quic_addr().expect("upstream addr");
    let mut admissions = raw_upstream.admissions().expect("upstream admissions");
    let upstream_trigger = raw_upstream.shutdown_trigger().clone();
    let upstream_task = tokio::spawn(raw_upstream.run());

    let mut edge_cli = fixture.cli("edge");
    edge_cli.token_file = Some(token_file);
    edge_cli.upstreams.push(crate::Endpoint {
        url: Some(format!(
            "https://localhost:{}/tenant-a",
            upstream_addr.port()
        )),
        ..Default::default()
    });
    let edge = start_node(resolve(edge_cli)).await;

    // 1. Peer accepting kixel's outbound dial sees `kixel/<version>`.
    let admission = within("upstream admission", admissions.next())
        .await
        .expect("upstream admission");
    assert_eq!(
        admission.request.implementation.as_deref(),
        Some(crate::IMPLEMENTATION),
        "dialed peer must observe kixel/<version> in SETUP"
    );
    drop(admission);

    // 2. External client connecting to kixel's public listener sees `kixel/<version>`.
    let client_origin = moq_tokio::origin::spawn();
    let client = tenant_client(&fixture.mesh.root, &jwt).with_subscriber(client_origin.clone());
    let url: url::Url = format!("https://localhost:{}/tenant-a", edge.public.port())
        .parse()
        .expect("edge URL");
    let conn = within("client connect", async { client.connect(url).await })
        .await
        .expect("client connect");
    // Wait for initial route sync so SERVER_SETUP has definitely landed.
    let client_routes = client_origin.consume().routes();
    within(
        "client route sync",
        kio::wait(|waiter| client_routes.poll_synced(waiter)),
    )
    .await;
    assert_eq!(
        conn.monitor().peer_implementation().as_deref(),
        Some(crate::IMPLEMENTATION),
        "connecting client must observe kixel/<version> in SETUP"
    );
    conn.close().await.expect("close client");

    stop_node(edge).await;
    upstream_trigger.start();
    upstream_task
        .await
        .expect("upstream task")
        .expect("upstream shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_phase_shutdown_refuses_new_external_while_peers_serve_draining_clients() {
    let fixture = Fixture::new();
    let jwt = tenant_jwt(&fixture.signing);

    let mut local_cli = fixture.cli("local");
    local_cli
        .peers
        .push(inbound_peer("edge", &fixture.identity("edge").hash));
    let local = start_node(resolve(local_cli)).await;

    // Configure edge with a 1-minute drain timeout AND an active proxy so we
    // also prove proxy Phase-1 exit does not prematurely fire cluster_trigger.
    let edge_toml = fixture.dir.path().join("edge-drain.toml");
    std::fs::write(&edge_toml, "drain_timeout = '1m'\n").expect("write edge toml");
    let mut edge_cli = fixture.cli("edge");
    edge_cli.config = Some(edge_toml);
    edge_cli.kixel = Some(true);
    edge_cli.dial.push(crate::config::DialMappingFile {
        path: "svc".into(),
        bind: "tcp://127.0.0.1:0".into(),
        protocol: None,
    });
    edge_cli.peers.push(outbound_peer(
        local.cluster,
        &fixture.identity("local").hash,
    ));
    let edge = start_node(resolve(edge_cli)).await;

    let (_local_route, local_track) = publish_origin_track(&local.origin, "tenant-a/cam", None);
    let mut routes = edge.origin.consume().routes();
    within("local route on edge", async {
        while let Some(event) = routes.next().await {
            if event.announce.prefix.as_str() == "tenant-a/cam"
                && matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                )
            {
                return;
            }
        }
        panic!("origin closed");
    })
    .await;

    // Connect an external viewer that stays open across GOAWAY (reconnect=true
    // keeps the draining session alive while handover attempts are refused).
    let viewer_origin = moq_tokio::origin::spawn();
    let viewer_client = tenant_client(&fixture.mesh.root, &jwt)
        .with_reconnect(true)
        .with_subscriber(viewer_origin.clone());
    let viewer_url: url::Url = format!("https://localhost:{}/tenant-a", edge.public.port())
        .parse()
        .expect("viewer URL");
    let viewer_conn = within("connect draining viewer", async {
        viewer_client.connect(viewer_url).await
    })
    .await
    .expect("connect draining viewer");
    let broadcast = within(
        "viewer request",
        viewer_origin.consume().request("cam", None),
    )
    .await
    .expect("viewer request");
    let mut viewer = within(
        "viewer subscribe",
        broadcast
            .track("video")
            .expect("viewer video track")
            .subscribe(None),
    )
    .await
    .expect("viewer subscribe");
    append_frame(&local_track, 10, b"before-drain");
    assert_eq!(read_next_payload(&mut viewer).await, b"before-drain");

    // Start Phase 1 (external drain).
    edge.trigger.start();
    within("external shutdown started", {
        let mut shutdown = edge.shutdown.clone();
        async move { shutdown.started().await }
    })
    .await;

    // 1. New external clients are refused immediately at shutdown start.
    let newcomer = tenant_client(&fixture.mesh.root, &jwt);
    let url: url::Url = format!("https://localhost:{}/tenant-a", edge.public.port())
        .parse()
        .expect("edge URL");
    assert!(
        within("new external client refused", async {
            newcomer.connect(url).await
        })
        .await
        .is_err(),
        "new external clients must be refused immediately once shutdown starts"
    );

    // 2. Cluster peer stays up and keeps delivering live media to the draining external client.
    append_frame(&local_track, 20, b"during-external-drain");
    assert_eq!(
        read_next_payload(&mut viewer).await,
        b"during-external-drain",
        "cluster peer must keep serving draining external client during Phase 1"
    );
    assert!(
        !edge.relay.is_finished(),
        "node must remain alive until draining external client leaves"
    );

    // 3. Once the external client closes, Phase 2 drains the cluster peer cleanly.
    viewer_conn.close().await.expect("close draining viewer");
    drop(viewer);
    drop(edge.auth);
    within("two-phase drain completes cleanly", edge.relay)
        .await
        .expect("edge task")
        .expect("edge clean shutdown");

    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fatal_proxy_exit_fires_cluster_shutdown_with_live_peer_and_long_drain() {
    for panic in [false, true] {
        let fixture = Fixture::new();
        let local_id = fixture.identity("local");
        let mut local_cli = fixture.cli("local");
        local_cli
            .peers
            .push(inbound_peer("edge", &fixture.identity("edge").hash));
        let local = start_node(resolve(local_cli)).await;

        let edge_toml = fixture.dir.path().join(format!("fatal-{panic}.toml"));
        std::fs::write(&edge_toml, "drain_timeout = '1m'\n").expect("write fatal toml");
        let mut edge_cli = fixture.cli("edge");
        edge_cli.config = Some(edge_toml);
        edge_cli.kixel = Some(true);
        edge_cli.dial.push(crate::config::DialMappingFile {
            path: "fatal".into(),
            bind: "udp://127.0.0.1:0".into(),
            protocol: None,
        });
        edge_cli
            .peers
            .push(outbound_peer(local.cluster, &local_id.hash));
        let config = resolve(edge_cli);

        let (builder, cluster_trigger) = crate::build_relay(config.relay);
        let relay = builder.load().await.expect("load edge");
        let edge_cluster = relay.cluster_addr().expect("edge cluster addr");
        let edge_shutdown = relay.shutdown().clone();
        let mut proxies = crate::spawn_proxies(&config.proxy, &relay)
            .await
            .expect("spawn proxies");
        let proxy_addr = proxies.bound[0];
        let ready = relay.ready();

        // Trigger the fatal proxy exit only after both an inbound mTLS peer is
        // connected and a Phase-1 guard is held, proving fatal exit fires
        // `cluster_trigger` immediately rather than waiting for Phase 1.
        let (fire_tx, fire_rx) = tokio::sync::oneshot::channel::<()>();
        proxies.tasks.spawn(async move {
            let _ = fire_rx.await;
            assert!(!panic, "injected fatal proxy panic");
            anyhow::bail!("injected fatal proxy error")
        });

        let node_task = tokio::spawn(crate::run_node(
            relay,
            cluster_trigger,
            config.policy,
            proxies,
        ));
        ready.wait().await.expect("ready");

        // Connect a real mTLS peer inbound to edge's cluster listener.
        let mut peer_cfg = moq_tokio::connect::Config::default();
        peer_cfg.bind = Some("127.0.0.1:0".parse().expect("loopback bind"));
        peer_cfg.version = vec!["moq-lite-07".parse().expect("lite-07")];
        peer_cfg.tls.root = vec![fixture.mesh.root.clone()];
        peer_cfg.tls.system_roots = Some(false);
        peer_cfg.tls.cert = Some(local_id.cert.clone());
        peer_cfg.tls.key = Some(local_id.key.clone());
        let peer_url: url::Url = format!("moql://localhost:{}/tenant-a", edge_cluster.port())
            .parse()
            .expect("peer URL");
        let inbound_peer = within("connect inbound peer", async {
            peer_cfg
                .init(Default::default())
                .expect("init peer client")
                .with_reconnect(false)
                .connect(peer_url)
                .await
        })
        .await
        .expect("inbound peer connect");

        // Hold Phase 1 open while triggering fatal proxy exit.
        let phase1_guard = edge_shutdown.serve();
        fire_tx.send(()).expect("send fatal trigger");

        // Cluster shutdown must fire immediately on fatal exit, closing the
        // inbound peer even while Phase 1 is still held open.
        within("inbound peer drained immediately on fatal exit", async {
            let _ = inbound_peer.closed().await;
        })
        .await;
        drop(phase1_guard);

        let error = within(
            "fatal exit finishes promptly despite 1m drain timeout and live peer",
            node_task,
        )
        .await
        .expect("node join")
        .expect_err("fatal proxy exit must return error");
        let expected = if panic {
            "injected fatal proxy panic"
        } else {
            "injected fatal proxy error"
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        // Verify proxy listener was released cleanly.
        tokio::net::UdpSocket::bind(proxy_addr)
            .await
            .expect("proxy listener released after fatal exit");

        stop_node(local).await;
    }
}
