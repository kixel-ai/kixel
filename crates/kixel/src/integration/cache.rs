//! Fan-out, route choice, and admission of relayed broadcasts.

use std::{collections::BTreeSet, path::Path, time::Duration};

use anyhow::{Context, Result};
use futures_util::StreamExt;
use moq_auth::{Claims, Prefix, SigningKey};
use moq_net::{frame::Frame, origin::RouteKind, track::Info};
use moq_relay::{cluster, sim};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

use super::{Fixture, IdentityFiles, finish_group, start_node, stop_node, tenant_client};
use crate::test::{prefixes, resolve, tls_request};
use crate::{LOCAL_COST, PeerAdmission, Policy};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

async fn within<T>(label: &str, fut: impl std::future::Future<Output = T>) -> T {
    kio::clock::timeout(TEST_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("{label} timed out"))
}

fn sim_run<F>(test: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    moq_tokio::crypto::install_default();
    kio::clock::sim::run(test);
}

fn inbound_endpoint(id: &str, hash: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: None,
        id: Some(id.into()),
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

async fn connect_cluster(
    root: &Path,
    identity: &IdentityFiles,
    addr: std::net::SocketAddr,
) -> Result<moq_tokio::Connection> {
    cluster_request(root, identity, addr, None).await
}

async fn cluster_request(
    root: &Path,
    identity: &IdentityFiles,
    addr: std::net::SocketAddr,
    jwt: Option<&str>,
) -> Result<moq_tokio::Connection> {
    let mut config = moq_tokio::connect::Config::default();
    config.version = vec!["moq-lite-07".parse().expect("lite-07")];
    config.tls.root = vec![root.to_owned()];
    config.tls.system_roots = Some(false);
    config.tls.cert = Some(identity.cert.clone());
    config.tls.key = Some(identity.key.clone());
    let client = config
        .init(Default::default())
        .context("init cluster mTLS client")?
        .with_reconnect(false);
    let mut url: url::Url = format!("moql://localhost:{}/tenant-a", addr.port())
        .parse()
        .expect("cluster URL");
    if let Some(jwt) = jwt {
        url.query_pairs_mut().append_pair("jwt", jwt);
    }
    let connection = kio::clock::timeout(Duration::from_secs(10), client.connect(url))
        .await
        .context("cluster connect timeout")?
        .context("cluster connect")?;
    Ok(connection)
}

async fn connect_viewer(
    root: &Path,
    jwt: &str,
    public: std::net::SocketAddr,
) -> Result<(
    moq_tokio::Connection,
    moq_net::origin::Producer,
    moq_net::track::Subscriber,
)> {
    let origin = moq_tokio::origin::spawn();
    let client = tenant_client(root, jwt).with_subscriber(origin.clone());
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .expect("viewer URL");
    let session = kio::clock::timeout(Duration::from_secs(10), client.connect(url))
        .await
        .context("viewer connect timeout")?
        .context("viewer connect")?;
    let broadcast = kio::clock::timeout(TEST_TIMEOUT, origin.consume().request("cam", None))
        .await
        .context("viewer request timeout")?
        .context("viewer request")?;
    let subscriber = kio::clock::timeout(
        TEST_TIMEOUT,
        broadcast
            .track("video")
            .context("viewer video track")?
            .subscribe(None),
    )
    .await
    .context("viewer subscribe timeout")?
    .context("viewer subscribe")?;
    Ok((session, origin, subscriber))
}

async fn publish_live(
    client: moq_tokio::Client,
    public: std::net::SocketAddr,
    payload: &'static [u8],
) -> (
    moq_tokio::Connection,
    moq_net::origin::Route,
    moq_net::track::Producer,
) {
    let origin = moq_tokio::origin::spawn();
    let route = origin
        .route("cam", Default::default())
        .expect("publish route");
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("publish track");
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .expect("publisher URL");
    let session = kio::clock::timeout(
        Duration::from_secs(10),
        client.with_publisher(origin.consume()).connect(url),
    )
    .await
    .expect("publisher connect timeout")
    .expect("publisher connect");
    let group = track
        .append_group(Frame::new(
            moq_net::Timestamp::from_millis(1).expect("timestamp"),
            payload,
        ))
        .expect("publisher group");
    finish_group(group);
    (session, route, track)
}

async fn edge_cluster(net: &sim::Net, name: &str, peers: Vec<cluster::Peer>) -> cluster::Cluster {
    let mut config = cluster::Config::default();
    config.connect = peers;
    let mut options = cluster::Options::new(config);
    options.cache = Some(moq_relay::cache::Cache::unbounded());
    options.sim = Some(moq_tokio::client::Sim::Network(net.network(name)));
    let mut connect = moq_tokio::connect::Config::default();
    connect.version = vec!["moq-lite-07".parse().expect("lite-07")];
    let (cluster, driver) = cluster::Cluster::new(options).expect("cluster init");
    let mut client = moq_tokio::client::Config::default();
    client.connect = connect;
    client.sim = Some(moq_tokio::client::Sim::Network(net.network(name)));
    let cluster = cluster.with_connect(client);
    drop(kio::clock::sim::spawn(async move {
        driver.run().await.expect("cluster driver")
    }));
    let started = cluster.clone().start().await.expect("cluster start");
    drop(kio::clock::sim::spawn(async move {
        started.run().await.expect("cluster run")
    }));
    cluster
}

fn publish_track(
    origin: &moq_net::origin::Producer,
    path: &str,
) -> (moq_net::origin::Route, moq_net::track::Producer) {
    let route = origin
        .route(path, Default::default())
        .expect("publish route");
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("track");
    (route, track)
}

async fn hold_track(origin: &moq_net::origin::Producer, path: &str) -> moq_net::track::Subscriber {
    let broadcast = within(
        "broadcast available",
        origin.consume().follow(path, None).expect("follow").available(),
    )
    .await
    .expect("route lookup")
    .expect("broadcast available");
    within(
        "track subscribe",
        broadcast
            .track("video")
            .expect("video track")
            .subscribe(None),
    )
    .await
    .expect("subscribe")
}

#[test]
fn single_upstream_copy_is_shared_and_closes_when_idle() {
    sim_run(async {
        let net = sim::Net::new();
        let upstream_origin = sim::relay_origin();
        let mut accepted = net.upstream("upstream", &upstream_origin);
        let edge = edge_cluster(
            &net,
            "edge",
            vec![cluster::Peer::new(net.url("upstream")).with_upstream(true)],
        )
        .await;
        let (_published, upstream_track) = publish_track(&upstream_origin, "tenant-a/cam");

        let mut subscribers = Vec::new();
        for _ in 0..3 {
            subscribers.push(hold_track(&edge.origin, "tenant-a/cam").await);
        }
        let group = upstream_track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"frame",
            ))
            .expect("group");
        finish_group(group);
        for subscriber in &mut subscribers {
            let mut group = within("receive group", subscriber.recv_group())
                .await
                .expect("receive group")
                .expect("published group");
            let frame = within("read frame", group.read_frame())
                .await
                .expect("read frame")
                .expect("published frame");
            assert_eq!(&frame.payload[..], b"frame");
        }
        let mut upstream_demand = upstream_track.clone();
        let demand = within(
            "upstream demand",
            kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter)),
        )
        .await
        .expect("upstream demand");
        assert!(
            demand.is_some(),
            "one upstream demand serves all three local viewers"
        );
        let upstream_session = within("upstream connection", accepted.next())
            .await
            .expect("upstream connection");
        assert_eq!(
            net.accepted("upstream"),
            1,
            "three local viewers share one link"
        );

        drop(subscribers);
        let idle = within(
            "idle demand",
            kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter)),
        )
        .await
        .expect("idle demand");
        assert!(idle.is_none(), "idle edge closes its upstream subscription");
        drop(upstream_session);
    });
}

#[test]
fn upstream_links_never_transit_between_upstreams() {
    sim_run(async {
        let net = sim::Net::new();
        let a = sim::relay_origin();
        let b = sim::relay_origin();
        let _a_sessions = net.upstream("a", &a);
        // `sim::Net::upstream` attaches a throwaway subscriber origin; wire `b`
        // as its own subscriber so routes offered by `edge` surface on `b`.
        let mut b_accepted = net.listen("b");
        let b_sub = b.clone();
        drop(kio::clock::sim::spawn(async move {
            let mut sessions = Vec::new();
            while let Some((link, version)) = b_accepted.next().await {
                let server = moq_net::Server::new()
                    .with_versions(version.into())
                    .with_publisher(b_sub.consume())
                    .with_subscriber(b_sub.clone());
                let Ok((session, driver)) =
                    server.accept(moq_net::clock::Instant::now(), link).await
                else {
                    continue;
                };
                drop(kio::clock::sim::spawn(moq_net::clock::run(driver)));
                sessions.push(session);
            }
        }));
        let mut announced = b.consume().routes();

        let edge = edge_cluster(
            &net,
            "edge",
            vec![
                cluster::Peer::new(net.url("a")).with_upstream(true),
                cluster::Peer::new(net.url("b")).with_upstream(true),
            ],
        )
        .await;
        let (_published, track) = publish_track(&a, "tenant-a/cam");
        let mut viewer = hold_track(&edge.origin, "tenant-a/cam").await;
        let group = track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"frame",
            ))
            .expect("group");
        finish_group(group);
        let mut group = within("receive group", viewer.recv_group())
            .await
            .expect("receive group")
            .expect("published group");
        let frame = within("read frame", group.read_frame())
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"frame");

        let _marker = edge
            .origin
            .route("tenant-a/local", Default::default())
            .expect("local marker route");
        within("upstream B marker route", async {
            while let Some(event) = announced.next().await {
                if matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                ) {
                    let path = event.announce.prefix.as_str();
                    assert_ne!(
                        path, "tenant-a/cam",
                        "upstream A's route was offered to upstream B"
                    );
                    if path == "tenant-a/local" {
                        return;
                    }
                }
            }
            panic!("upstream B origin closed before marker route");
        })
        .await;
    });
}

#[test]
fn local_mtls_peer_grant_carries_a_broadcast_over_the_local_link() {
    let leaf = "11".repeat(32);
    let root = "33".repeat(32);
    let policy = Policy::new(
        None,
        vec![PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.clone()].into_iter().collect(),
            publish: prefixes(&["tenant-a"]),
            subscribe: prefixes(&["tenant-a"]),
            push: moq_net::Prefixes::new(),
            listen: moq_net::Prefixes::new(),
            dial: moq_net::Prefixes::new(),
            accept: moq_net::Prefixes::new(),
        }],
        BTreeSet::new(),
        false,
    );
    let lease = policy
        .admit(&tls_request(&leaf, &[&leaf, &root]))
        .expect("peer admission");
    let grant = lease.grant();
    assert_eq!(grant.link, Some(moq_auth::Link::Peer));
    let expires = kio::clock::Wall::from_unix_secs(2_000_000_000);
    let mut rules = policy.rules();
    rules.deadlines.insert(leaf, expires);
    policy.replace(rules);
    assert_eq!(lease.grant().expires, Some(expires));

    sim_run(async {
        let net = sim::Net::new();
        let peer_origin = sim::relay_origin();
        let mut accepted = net.upstream("peer", &peer_origin);
        let edge = edge_cluster(
            &net,
            "edge-mtls",
            vec![cluster::Peer::new(net.url("peer")).with_cost(LOCAL_COST)],
        )
        .await;
        let (_route, track) = publish_track(&peer_origin, "tenant-a/cam");
        let mut viewer = hold_track(&edge.origin, "tenant-a/cam").await;
        let group = track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"local-peer",
            ))
            .expect("group");
        finish_group(group);
        let mut group = within("receive local peer group", viewer.recv_group())
            .await
            .expect("receive group")
            .expect("published group");
        let frame = within("read local peer frame", group.read_frame())
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"local-peer");
        assert_eq!(net.accepted("peer"), 1);
        drop(
            within("peer connection", accepted.next())
                .await
                .expect("peer connection"),
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_nodes_use_mtls_jwt_and_prefer_the_cheaper_local_route() {
    let fixture = Fixture::new();
    let Fixture {
        dir,
        mesh,
        signing,
        auth_key,
    } = &fixture;
    let jwt = tenant_jwt(signing);
    let token_file = dir.path().join("upstream.jwt");
    std::fs::write(&token_file, &jwt).expect("write upstream token");

    let local_identity = fixture.identity("local");
    let edge_identity = fixture.identity("edge");
    let unlisted_identity = fixture.identity("unlisted");
    let revoked_identity = fixture.identity("revoked");
    let revoked_intermediate = fixture.identity("revoked-intermediate");

    let local_config_path = dir.path().join("local-inbound.toml");
    std::fs::write(
        &local_config_path,
        format!(
            "auth_key = {auth_key:?}\nmesh_ca = [{mesh_root:?}]\npeer_cert = {peer_cert:?}\npeer_key = {peer_key:?}\ncluster_listen = \"127.0.0.1:0\"\n\n[listen]\nbind = \"127.0.0.1:0\"\n[listen.tls]\ncert = [{public_cert:?}]\nkey = [{public_key:?}]\n\n[[peer]]\nid = \"edge\"\nroot = \"tenant-a\"\ncert_hashes = [{edge_hash:?}]\n",
            auth_key = auth_key.display(),
            mesh_root = mesh.root.display(),
            peer_cert = local_identity.cert.display(),
            peer_key = local_identity.key.display(),
            public_cert = local_identity.public_cert.display(),
            public_key = local_identity.public_key.display(),
            edge_hash = edge_identity.hash,
        ),
    )
    .expect("write inbound-only node config");
    let local_cli = crate::Cli {
        config: Some(local_config_path),
        ..Default::default()
    };
    let local = start_node(resolve(local_cli)).await;

    let mut upstream_cli = fixture.cli("upstream");
    upstream_cli
        .peers
        .push(inbound_endpoint("edge", &edge_identity.hash));
    let upstream = start_node(resolve(upstream_cli)).await;

    let mut edge_cli = fixture.cli("edge");
    edge_cli.token_file = Some(token_file);
    edge_cli.upstreams.push(crate::Endpoint {
        url: Some(format!(
            "https://localhost:{}/tenant-a",
            upstream.public.port()
        )),
        cost: Some(10),
        ..Default::default()
    });
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        root: Some("tenant-a".into()),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        ..Default::default()
    });
    edge_cli.revoked_certs.insert(revoked_identity.hash.clone());
    edge_cli
        .revoked_certs
        .insert(mesh.intermediate_hash.clone());
    // Configure inbound-only admissions through the normal CLI/config path.
    edge_cli
        .peers
        .push(inbound_endpoint("revoked", &revoked_identity.hash));
    edge_cli.peers.push(inbound_endpoint(
        "revoked-intermediate",
        &revoked_intermediate.hash,
    ));
    let edge_config = resolve(edge_cli);
    let policy = edge_config.policy.clone();
    let edge = start_node(edge_config).await;

    // TLS rejects a client signed by another CA before admission sees it.
    let wrong_ca = {
        let mut root_params = CertificateParams::new(Vec::new()).expect("wrong root params");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("wrong root key");
        let issuer = Issuer::new(root_params, root_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("wrong leaf key");
        let params = CertificateParams::new(["localhost".to_owned()]).expect("wrong leaf params");
        let cert = params.signed_by(&key, &issuer).expect("wrong leaf cert");
        let cert_path = dir.path().join("wrong-ca.pem");
        let key_path = dir.path().join("wrong-ca.key");
        std::fs::write(&cert_path, cert.pem()).expect("write wrong leaf");
        std::fs::write(
            &key_path,
            pem::encode(&pem::Pem::new("PRIVATE KEY", key.serialized_der())),
        )
        .expect("write wrong leaf key");
        IdentityFiles {
            cert: cert_path.clone(),
            key: key_path.clone(),
            public_cert: cert_path,
            public_key: key_path,
            hash: String::new(),
        }
    };
    assert!(
        connect_cluster(&mesh.root, &wrong_ca, edge.cluster)
            .await
            .is_err(),
        "wrong-CA client is rejected by the mTLS listener"
    );
    assert!(
        connect_cluster(&mesh.root, unlisted_identity, edge.cluster)
            .await
            .is_err(),
        "unlisted leaf is rejected by in-process admission"
    );
    assert!(
        cluster_request(&mesh.root, local_identity, edge.cluster, Some(&jwt))
            .await
            .is_err(),
        "a valid JWT cannot be combined with a listed mTLS peer"
    );
    let listed = connect_cluster(&mesh.root, local_identity, edge.cluster)
        .await
        .expect("listed, unrevoked leaf is admitted");
    let overlapping = connect_cluster(&mesh.root, local_identity, edge.cluster)
        .await
        .expect("overlapping reconnect is admitted");
    assert!(listed.poll_closed(&kio::Waiter::noop()).is_pending());
    assert!(overlapping.poll_closed(&kio::Waiter::noop()).is_pending());
    let expires = kio::clock::wall() + Duration::from_secs(3600);
    let mut rules = policy.rules();
    rules.deadlines.insert(local_identity.hash.clone(), expires);
    policy.replace(rules.clone());
    assert!(listed.poll_closed(&kio::Waiter::noop()).is_pending());
    assert!(overlapping.poll_closed(&kio::Waiter::noop()).is_pending());
    rules.revoked.insert(local_identity.hash.clone());
    policy.replace(rules);
    for session in [listed, overlapping] {
        expect_revoked(session).await;
    }
    assert!(
        connect_cluster(&mesh.root, local_identity, edge.cluster)
            .await
            .is_err(),
        "revoked peer cannot reconnect"
    );
    assert!(
        connect_cluster(&mesh.root, revoked_identity, edge.cluster)
            .await
            .is_err(),
        "revoked leaf is rejected by in-process admission"
    );
    assert!(
        connect_cluster(&mesh.root, revoked_intermediate, edge.cluster)
            .await
            .is_err(),
        "revoked intermediate is rejected by in-process admission"
    );

    let mut routes = edge.origin.consume().routes();
    let upstream_client = tenant_client(&mesh.root, &jwt);
    let (_upstream_session, _upstream_route, upstream_track) =
        publish_live(upstream_client, upstream.public, b"upstream-route").await;

    let upstream_cost = kio::clock::timeout(Duration::from_secs(10), async {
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
    .expect("edge route timeout")
    .expect("edge route announcement");
    assert_eq!(
        upstream_cost, 11,
        "the edge is connected to the configured higher-cost upstream route"
    );

    // Three real JWT subscribers consume the same cached upstream broadcast.
    let mut viewers = Vec::new();
    for _ in 0..3 {
        viewers.push(
            connect_viewer(&mesh.root, &jwt, edge.public)
                .await
                .expect("connect tenant viewer"),
        );
    }
    let mut upstream_demand = upstream_track.clone();
    let demand = within(
        "upstream demand",
        kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter)),
    )
    .await
    .expect("upstream demand");
    assert!(
        demand.is_some(),
        "three JWT subscribers share one upstream subscription"
    );
    for (_, _, subscriber) in &mut viewers {
        let mut group = within("viewer group", subscriber.recv_group())
            .await
            .expect("viewer group")
            .expect("viewer track open");
        let frame = within("viewer frame", group.read_frame())
            .await
            .expect("viewer frame")
            .expect("frame");
        assert_eq!(&frame.payload[..], b"upstream-route");
    }
    drop(viewers);
    let idle = kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            if kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
                .await
                .expect("idle demand")
                .is_none()
            {
                return true;
            }
        }
    })
    .await
    .expect("idle demand timeout");
    assert!(idle, "idle viewers close the upstream subscription");

    let local_client = tenant_client(&mesh.root, &jwt);
    let (_local_session, _local_route, _local_track) =
        publish_live(local_client, local.public, b"local-route").await;
    let local_cost = kio::clock::timeout(Duration::from_secs(10), async {
        while let Some(event) = routes.next().await {
            if event.announce.prefix.as_str() == "tenant-a/cam"
                && matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                )
                && event.announce.route.cost().value() == LOCAL_COST + 1
            {
                return Some(event.announce.route.cost().value());
            }
        }
        None
    })
    .await
    .expect("local route timeout")
    .expect("local route announcement");
    assert_eq!(
        local_cost,
        LOCAL_COST + 1,
        "the cheaper local mTLS route replaces the upstream route"
    );

    let (_viewer_session, _viewer_origin, mut viewer) =
        connect_viewer(&mesh.root, &jwt, edge.public)
            .await
            .expect("connect local viewer");
    let mut group = within("local viewer group", viewer.recv_group())
        .await
        .expect("local viewer group")
        .expect("local viewer track open");
    let frame = within("local viewer frame", group.read_frame())
        .await
        .expect("local viewer frame")
        .expect("local frame");
    assert_eq!(&frame.payload[..], b"local-route");

    stop_node(edge).await;
    stop_node(upstream).await;
    stop_node(local).await;
}

async fn expect_revoked(session: moq_tokio::Connection) {
    let _ = kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| session.poll_closed(waiter)),
    )
    .await
    .expect("revocation must close each live session");
}

#[tokio::test]
async fn live_mtls_withdrawal_and_issuer_revocation_during_rotation() {
    let fixture = Fixture::new();
    let local = fixture.identity("local");
    let successor = fixture.identity("revoked-intermediate");
    let mut cli = fixture.cli("edge");
    let mut peer = inbound_endpoint("local", &local.hash);
    peer.cert_hashes
        .push(crate::CertificateHash::Text(successor.hash.clone()));
    cli.peers.push(peer);
    let config = resolve(cli);
    let policy = config.policy.clone();
    let edge = start_node(config).await;
    let mut rules = policy.rules();
    let far = kio::clock::Wall::UNIX_EPOCH + Duration::from_nanos(u64::MAX);
    rules.deadlines.insert(successor.hash.clone(), far);
    policy.replace(rules.clone());
    let connect = |identity| connect_cluster(&fixture.mesh.root, identity, edge.cluster);
    let old = connect(local).await.unwrap();
    let current = connect(successor).await.unwrap();

    // Neither the peer ID nor its effective deadline changes. Removing
    // the old, unexpired leaf must end just its own connection.
    assert!(rules.peers[0].cert_hashes.remove(&local.hash));
    policy.replace(rules.clone());
    expect_revoked(old).await;
    assert!(current.poll_closed(&kio::Waiter::noop()).is_pending());

    rules.revoked.insert(fixture.mesh.intermediate_hash.clone());
    policy.replace(rules);
    expect_revoked(current).await;
    assert!(connect(successor).await.is_err());
    stop_node(edge).await;
}
