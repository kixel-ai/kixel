//! End-to-end invariants for the node policy and relay topology.
//!
//! The first three tests use moq-relay's in-memory network. This keeps the tests
//! deterministic while still running the real origin, cache, route, and peer
//! drivers. The admission tests exercise the same requests the QUIC listeners
//! hand to the embedded decider.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
};

use base64::Engine;
use futures_util::StreamExt;
use moq_auth::{Algorithm, Claims, Prefix, SigningKey, Token, Transport};
use moq_net::{frame::Frame, origin::RouteKind, track::Info};
use moq_relay::{cluster, sim};

use super::test::{prefixes, tls_request};
use super::{Endpoint, KixelSetting, LOCAL_COST, PeerAdmission, Policy, PrefixInput};

fn sim_run<F>(test: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    moq_tokio::crypto::install_default();
    kio::clock::sim::run(test);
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
    let broadcast = origin
        .consume()
        .follow(path, None)
        .expect("follow")
        .available()
        .await
        .expect("route lookup")
        .expect("broadcast available");
    broadcast
        .track("video")
        .expect("video track")
        .subscribe(None)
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
        #[allow(deprecated)]
        group.finish().expect("finish group");
        for subscriber in &mut subscribers {
            let mut group = subscriber
                .recv_group()
                .await
                .expect("receive group")
                .expect("published group");
            let frame = group
                .read_frame()
                .await
                .expect("read frame")
                .expect("published frame");
            assert_eq!(&frame.payload[..], b"frame");
        }
        let mut upstream_demand = upstream_track.clone();
        let demand = kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
            .await
            .expect("upstream demand");
        assert!(
            demand.is_some(),
            "one upstream demand serves all three local viewers"
        );
        let upstream_session = accepted.next().await.expect("upstream connection");
        assert_eq!(
            net.accepted("upstream"),
            1,
            "three local viewers share one link"
        );

        drop(subscribers);
        let idle = kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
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
        let _b_sessions = net.upstream("b", &b);
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut announced = b.consume().routes();
        let seen = events.clone();
        drop(kio::clock::sim::spawn(async move {
            while let Some(event) = announced.next().await {
                if matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                ) {
                    seen.lock().unwrap().push(event.announce.prefix.to_string());
                }
            }
        }));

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
        #[allow(deprecated)]
        group.finish().expect("finish group");
        let mut group = viewer
            .recv_group()
            .await
            .expect("receive group")
            .expect("published group");
        let frame = group
            .read_frame()
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"frame");
        assert!(
            events.lock().unwrap().is_empty(),
            "upstream A's route was not offered to upstream B"
        );
    });
}

#[test]
fn local_mtls_admission_rejects_wrong_ca_unlisted_and_revoked_chain() {
    let leaf = "11".repeat(32);
    let intermediate = "22".repeat(32);
    let root = "33".repeat(32);
    let policy = Policy {
        auth_key: None,
        peers: vec![PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.clone()].into_iter().collect(),
            publish: prefixes(&["tenant-a"]),
            subscribe: prefixes(&["tenant-a"]),
            dial: moq_net::Prefixes::new(),
            accept: moq_net::Prefixes::new(),
        }],
        revoked_certs: [intermediate.clone()].into_iter().collect(),
        kixel: false,
        active: Arc::new(Mutex::new(HashMap::new())),
    };
    assert!(
        policy
            .admit(&tls_request(&leaf, &[&leaf, &intermediate]))
            .is_err(),
        "revoked intermediate"
    );
    assert!(
        policy
            .admit(&tls_request(&"44".repeat(32), &[&"44".repeat(32)]))
            .is_err(),
        "unlisted leaf"
    );
    assert!(
        policy.admit(&tls_request(&leaf, &[&leaf, &root])).is_ok(),
        "valid chain"
    );

    let mut endpoint = Endpoint::from_url("moqt://127.0.0.1:443".into());
    endpoint
        .cert_hashes
        .push(super::CertificateHash::Text(leaf));
    endpoint.root = Some("tenant-a".into());
    let node = super::Cli {
        listen_cert: Some("listen.pem".into()),
        listen_key: Some("listen.key".into()),
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["ca.pem".into()],
        peer_cert: Some("cert.pem".into()),
        peer_key: Some("key.pem".into()),
        peers: vec![endpoint],
        ..Default::default()
    };
    assert!(
        node.resolve().is_ok(),
        "mTLS listener and connect policy resolve together"
    );
}

#[test]
fn local_mtls_peer_grant_carries_a_broadcast_over_the_local_link() {
    let leaf = "11".repeat(32);
    let root = "33".repeat(32);
    let policy = Policy {
        auth_key: None,
        peers: vec![PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.clone()].into_iter().collect(),
            publish: prefixes(&["tenant-a"]),
            subscribe: prefixes(&["tenant-a"]),
            dial: moq_net::Prefixes::new(),
            accept: moq_net::Prefixes::new(),
        }],
        revoked_certs: BTreeSet::new(),
        kixel: false,
        active: Arc::new(Mutex::new(HashMap::new())),
    };
    let (grant, lease) = policy
        .admit(&tls_request(&leaf, &[&leaf, &root]))
        .expect("peer admission");
    assert_eq!(grant.link, Some(moq_auth::Link::Peer));
    assert!(lease.is_some(), "peer admission keeps a renewable lease");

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
        #[allow(deprecated)]
        group.finish().expect("finish group");
        let mut group = viewer
            .recv_group()
            .await
            .expect("receive group")
            .expect("published group");
        let frame = group
            .read_frame()
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"local-peer");
        assert_eq!(net.accepted("peer"), 1);
        drop(accepted.next().await.expect("peer connection"));
    });
}

#[test]
fn client_jwt_isolation_rejects_bad_tokens_and_never_grants_peer_or_tunnel_rights() {
    moq_tokio::crypto::install_default();
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let valid = Claims::default()
        .with_root("tenant-a")
        .with_subscribe(["cam".parse::<Prefix>().unwrap()])
        .with_id(moq_auth::TokenId::decode("ordinary-jti").unwrap());
    let token = signing.sign(&valid).expect("token");
    let policy = Policy {
        auth_key: Some(signing.verifying().expect("verify key")),
        peers: Vec::new(),
        revoked_certs: BTreeSet::new(),
        kixel: true,
        active: Arc::new(Mutex::new(HashMap::new())),
    };
    let mut request = moq_auth::Request::new("client", Transport::Quic, "/tenant-a/cam");
    request.token = Some(Token::new(Token::OUT_OF_BAND, token));
    let (grant, lease) = policy.admit(&request).expect("ordinary JWT admitted");
    assert!(lease.is_none());
    assert_eq!(grant.link, None);
    assert!(
        grant.root.is_none(),
        "JWT prefixes stay relative to the dialed path"
    );
    assert!(grant.subscribe.path.iter().all(moq_auth::Prefix::is_empty));
    assert!(grant.dial.is_empty() && grant.accept.is_empty());

    request.token = Some(Token::new(Token::OUT_OF_BAND, b"not-a-jwt"));
    assert!(policy.admit(&request).is_err(), "invalid JWT refused");
    request.token = Some(Token::new(
        Token::OUT_OF_BAND,
        signing
            .sign(
                &Claims::default()
                    .with_root("other")
                    .with_subscribe(["cam".parse::<Prefix>().unwrap()])
                    .with_expires(kio::clock::Wall::UNIX_EPOCH),
            )
            .unwrap(),
    ));
    assert!(
        policy.admit(&request).is_err(),
        "expired or wrong-root JWT refused"
    );
}

#[test]
fn explicit_scopes_keep_kixel_tunnels_empty_by_default() {
    let mut peer = Endpoint::from_url("moqt://peer".into());
    peer.publish = PrefixInput::Many(Vec::new());
    peer.subscribe = PrefixInput::Many(Vec::new());
    peer.dial = PrefixInput::Many(Vec::new());
    peer.accept = PrefixInput::Many(Vec::new());
    assert!(super::prefixes_or_all(&peer.publish).unwrap().is_empty());
    assert!(super::prefixes_or_empty(&peer.dial).unwrap().is_empty());
    assert!(!KixelSetting::Bool(false).enabled());
}

#[test]
fn upstream_token_root_is_checked_against_the_url_without_being_doubled() {
    let token_path = std::env::temp_dir().join(format!(
        "kixel-upstream-root-{}-{}.jwt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let payload = serde_json::to_string(&Claims::default().with_root("tenant-a")).expect("claims");
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).expect("token file");
    let base = || super::Cli {
        listen_cert: Some("listen.pem".into()),
        listen_key: Some("listen.key".into()),
        token_file: Some(token_path.clone()),
        ..Default::default()
    };

    let mut rootless = base();
    rootless
        .upstreams
        .push(super::Endpoint::from_url("https://relay.example/".into()));
    let rootless = rootless.resolve().expect("rootless upstream");
    assert_eq!(rootless.relay.cluster.connect[0].root(), None);

    let mut nested = base();
    nested.upstreams.push(super::Endpoint::from_url(
        "https://relay.example/tenant-a/room".into(),
    ));
    let nested = nested.resolve().expect("nested upstream");
    assert_eq!(
        nested.relay.cluster.connect[0].root(),
        Some("tenant-a/room")
    );

    let mut mismatch = base();
    mismatch.upstreams.push(super::Endpoint::from_url(
        "https://relay.example/other".into(),
    ));
    assert!(
        mismatch.resolve().is_err(),
        "mismatched roots refuse startup"
    );
    std::fs::remove_file(token_path).expect("remove token file");
}
