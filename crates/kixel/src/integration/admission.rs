//! Who the policy admits, and with what rights.

use std::collections::BTreeSet;

use base64::Engine;
use moq_auth::{Algorithm, Claims, Prefix, SigningKey, Token, Transport};

use crate::test::{prefixes, tls_request};
use crate::{Endpoint, KixelSetting, PeerAdmission, Policy, PrefixInput};

#[test]
fn local_mtls_admission_rejects_wrong_ca_unlisted_and_revoked_chain() {
    let leaf = "11".repeat(32);
    let intermediate = "22".repeat(32);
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
        [intermediate.clone()].into_iter().collect(),
        false,
    );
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
        .push(crate::CertificateHash::Text(leaf));
    endpoint.root = Some("tenant-a".into());
    let node = crate::Cli {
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
fn client_jwt_isolation_rejects_bad_tokens_and_never_grants_peer_or_tunnel_rights() {
    moq_tokio::crypto::install_default();
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let valid = Claims::default()
        .with_root("tenant-a")
        .with_subscribe(["cam".parse::<Prefix>().unwrap()])
        .with_push(["cam".parse::<Prefix>().unwrap()])
        .with_listen(["cam".parse::<Prefix>().unwrap()])
        .with_id(moq_auth::TokenId::decode("ordinary-jti").unwrap());
    let token = signing.sign(&valid).expect("token");
    let policy = Policy::new(
        Some(signing.verifying().expect("verify key")),
        Vec::new(),
        BTreeSet::new(),
        true,
    );
    let mut request = moq_auth::Request::new("client", Transport::Quic, "/tenant-a/cam");
    request.token = Some(Token::new(Token::OUT_OF_BAND, token));
    let lease = policy.admit(&request).expect("ordinary JWT admitted");
    let grant = lease.grant();
    assert_eq!(grant.link, None);
    assert!(
        grant.root.is_none(),
        "JWT prefixes stay relative to the dialed path"
    );
    assert!(grant.subscribe.path.iter().all(moq_auth::Prefix::is_empty));
    assert_eq!(grant.push, prefixes(&[""]));
    assert_eq!(grant.listen, prefixes(&[""]));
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
                    .with_expires(kio::clock::Wall::now() + std::time::Duration::from_secs(3600)),
            )
            .unwrap(),
    ));
    assert!(policy.admit(&request).is_err(), "wrong-root JWT refused");
    request.token = Some(Token::new(
        Token::OUT_OF_BAND,
        signing
            .sign(
                &Claims::default()
                    .with_root("tenant-a")
                    .with_subscribe(["cam".parse::<Prefix>().unwrap()])
                    .with_expires(kio::clock::Wall::UNIX_EPOCH),
            )
            .unwrap(),
    ));
    assert!(policy.admit(&request).is_err(), "expired JWT refused");
}

#[test]
fn explicit_scopes_keep_kixel_tunnels_empty_by_default() {
    let mut peer = Endpoint::from_url("moqt://peer".into());
    assert!(matches!(peer.publish, PrefixInput::None));
    assert!(matches!(peer.subscribe, PrefixInput::None));
    assert!(matches!(peer.dial, PrefixInput::None));
    assert!(matches!(peer.accept, PrefixInput::None));
    assert!(matches!(peer.push, PrefixInput::None));
    assert!(matches!(peer.listen, PrefixInput::None));
    assert_eq!(
        crate::prefixes_or_all(&peer.publish).unwrap(),
        moq_net::Prefixes::all()
    );
    assert_eq!(
        crate::prefixes_or_all(&peer.subscribe).unwrap(),
        moq_net::Prefixes::all()
    );
    assert!(crate::prefixes_or_empty(&peer.dial).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.accept).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.push).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.listen).unwrap().is_empty());

    peer.publish = PrefixInput::Many(Vec::new());
    peer.subscribe = PrefixInput::Many(Vec::new());
    peer.dial = PrefixInput::Many(Vec::new());
    peer.accept = PrefixInput::Many(Vec::new());
    assert!(crate::prefixes_or_all(&peer.publish).unwrap().is_empty());
    assert!(crate::prefixes_or_all(&peer.subscribe).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.dial).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.accept).unwrap().is_empty());
    assert_eq!(KixelSetting::Bool(false).enabled(), Some(false));
}

#[test]
fn upstream_token_root_is_checked_against_the_url_without_being_doubled() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("upstream.jwt");
    let payload = serde_json::to_string(&Claims::default().with_root("tenant-a")).expect("claims");
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).expect("token file");
    let base = || crate::Cli {
        listen_cert: Some("listen.pem".into()),
        listen_key: Some("listen.key".into()),
        token_file: Some(token_path.clone()),
        ..Default::default()
    };

    let mut rootless = base();
    rootless
        .upstreams
        .push(crate::Endpoint::from_url("https://relay.example/".into()));
    let rootless = rootless.resolve().expect("rootless upstream");
    assert_eq!(rootless.relay.cluster.connect[0].root(), None);

    let mut nested = base();
    nested.upstreams.push(crate::Endpoint::from_url(
        "https://relay.example/tenant-a/room".into(),
    ));
    let nested = nested.resolve().expect("nested upstream");
    assert_eq!(
        nested.relay.cluster.connect[0].root(),
        Some("tenant-a/room")
    );

    let mut explicit = base();
    explicit.upstreams.push(crate::Endpoint {
        url: Some("https://relay.example/tenant-a/room".into()),
        root: Some("tenant-a".into()),
        ..Default::default()
    });
    let explicit = explicit.resolve().expect("explicit local root upstream");
    assert_eq!(explicit.relay.cluster.connect[0].root(), Some("tenant-a"));

    let mut mismatch = base();
    mismatch.upstreams.push(crate::Endpoint::from_url(
        "https://relay.example/other".into(),
    ));
    assert!(
        mismatch.resolve().is_err(),
        "mismatched roots refuse startup"
    );
}

#[tokio::test]
async fn live_node_preserves_each_jwt_cap_and_refuses_conflicting_tokens() {
    let fixture = super::Fixture::new();
    let node = super::start_node(crate::test::resolve(fixture.cli("edge"))).await;
    let claims = Claims::default()
        .with_root("tenant")
        .with_publish([Prefix::all()])
        .with_subscribe([Prefix::all()])
        .with_push([Prefix::all()])
        .with_listen([Prefix::all()]);
    let request = |claims: &Claims| {
        let mut request = node.auth.request(Transport::Embedded, "/tenant");
        let jwt = fixture.signing.sign(claims).unwrap();
        request.token = Some(Token::new(Token::OUT_OF_BAND, jwt));
        request
    };

    // This embedded transport has no pacer. Only the capped credentials
    // should reach the relay's specific "cannot enforce" refusal.
    let lease = node.auth.admit(request(&claims)).await.unwrap();
    let grant = lease.granted();
    assert_eq!(grant.link, None);
    assert!(grant.dial.is_empty() && grant.accept.is_empty());
    assert!(grant.push.is_empty() && grant.listen.is_empty());
    drop(lease);
    for capped in [
        claims
            .clone()
            .with_publish_rate(moq_auth::Rate::from_bps(8000).unwrap()),
        claims
            .clone()
            .with_subscribe_rate(moq_auth::Rate::from_bps(16000).unwrap()),
    ] {
        assert!(matches!(
            node.auth.admit(request(&capped)).await,
            Err(moq_relay::auth::Error::Unenforced { .. })
        ));
    }

    let other = fixture
        .signing
        .sign(&claims.clone().with_root("tenant/cam"))
        .unwrap();
    let mut conflict = request(&claims);
    conflict.query = Some(format!("%6awt={other}"));
    assert!(matches!(
        node.auth.admit(conflict).await,
        Err(moq_relay::auth::Error::Refused(_))
    ));
    super::stop_node(node).await;
}

async fn wait_for_route(origin: &moq_net::origin::Producer, path: &str) {
    let mut routes = origin.consume().with_hidden(true).routes();
    kio::clock::timeout(std::time::Duration::from_secs(10), async {
        while let Some(event) = routes.next().await {
            if event.kind != moq_net::origin::RouteKind::End
                && event.announce.prefix.as_str() == path
            {
                return;
            }
        }
        panic!("origin closed while waiting for {path}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for route {path}"));
}

async fn wait_for_tunnel_accept(
    dialer: &moq_relay::kixel::Tunnels,
    acceptor_node: &moq_relay::kixel::Tunnels,
    path: &str,
) {
    let kpath = kixel_net::Path::new(path).unwrap();
    let acceptor = acceptor_node
        .accept(kixel_net::stream::Claim::new(kpath.clone()))
        .expect("claim tunnel");
    let accept_task = tokio::spawn(async move {
        acceptor.accept().await.accept();
    });
    kio::clock::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match dialer
                .dial(kixel_net::stream::Dial::new(kpath.clone()), None)
                .await
            {
                Ok(mut dialed) => {
                    dialed.answer.accepted().await.expect("tunnel accepted");
                    return;
                }
                Err(kixel_net::stream::Error::Refused(_)) => tokio::task::yield_now().await,
                Err(err) => panic!("unexpected tunnel error on {path}: {err}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for tunnel {path}"));
    accept_task.await.expect("accept task");
}

async fn wait_for_push_deliver(
    pusher: &moq_relay::kixel::Push,
    listener_node: &moq_relay::kixel::Push,
    prefix: &str,
    offer_path: &str,
) {
    let listener = listener_node
        .listen(moq_net::link::push::Claim::new(
            moq_net::Path::new(prefix).unwrap(),
        ))
        .expect("listen push");
    let offer_p = moq_net::Path::new(offer_path).unwrap();
    kio::clock::timeout(
        std::time::Duration::from_secs(10),
        pusher.listening(&offer_p, false),
    )
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for push listener {prefix}"));
    let source = moq_net::broadcast::Info::new()
        .produce()
        .create_track(
            "video",
            moq_net::track::Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("push source");
    super::finish_group(
        source
            .append_group(moq_net::frame::Frame::new(
                moq_net::Timestamp::ZERO,
                b"ok".as_slice(),
            ))
            .expect("push group"),
    );
    let _finished = source.clone().finish().expect("finish push source");
    let offer = moq_net::link::push::Offer::new(offer_p, source.name());
    let publish = pusher
        .publish(offer, &source, None)
        .await
        .expect("publish push");
    let incoming = kio::clock::timeout(std::time::Duration::from_secs(10), listener.accept())
        .await
        .expect("push accept timeout");
    let mut sub = incoming.accept(moq_net::link::push::Tune::default());
    let mut group = sub.recv_group().await.unwrap().unwrap();
    let frame = group.read_frame().await.unwrap().unwrap();
    assert_eq!(&frame.payload[..], b"ok");
    assert!(group.read_frame().await.unwrap().is_none());
    assert!(sub.recv_group().await.unwrap().is_none());
    kio::clock::timeout(std::time::Duration::from_secs(10), publish.closed())
        .await
        .expect("push close timeout")
        .expect("push completion");
}

async fn connected_link_ids(peers: &moq_relay::cluster::Peers) -> (Vec<u64>, u64) {
    let mut peers = peers.clone();
    kio::clock::timeout(std::time::Duration::from_secs(10), async move {
        loop {
            let snapshot = kio::wait(|waiter| peers.poll_changed(waiter))
                .await
                .expect("peer snapshot");
            let ids: Vec<u64> = snapshot
                .peers
                .iter()
                .flat_map(|peer| peer.connections.iter().map(|c| c.id))
                .collect();
            if !ids.is_empty() {
                let reconnects: u64 = snapshot.peers.iter().map(|peer| peer.reconnects).sum();
                return (ids, reconnects);
            }
        }
    })
    .await
    .expect("peer link timeout")
}

fn mtls_client(
    root: &std::path::Path,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> moq_tokio::Client {
    let mut config = moq_tokio::connect::Config::default();
    config.version = vec!["moq-lite-07".parse().expect("lite-07")];
    config.tls.root = vec![root.to_owned()];
    config.tls.system_roots = Some(false);
    config.tls.cert = Some(cert.to_owned());
    config.tls.key = Some(key.to_owned());
    config
        .init(Default::default())
        .expect("init mTLS client")
        .with_reconnect(false)
}

fn assert_closed_session_error(
    result: Result<(), moq_tokio::Error>,
    expected: moq_net::SessionError,
) {
    match result {
        Err(moq_tokio::Error::MoqNet(moq_net::Error::Session(actual))) => {
            assert_eq!(actual, expected, "unexpected session error: {actual:?}");
        }
        other => panic!("expected MoqNet session error {expected:?}, got {other:?}"),
    }
}

async fn expect_session_error(
    client: moq_tokio::Client,
    url: url::Url,
    expected: moq_net::SessionError,
) {
    let result = match kio::clock::timeout(std::time::Duration::from_secs(10), client.connect(url))
        .await
        .expect("connect timeout")
    {
        Ok(session) => kio::clock::timeout(std::time::Duration::from_secs(10), session.closed())
            .await
            .expect("refused session stayed open"),
        Err(err) => Err(err),
    };
    assert_closed_session_error(result, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_accepted_peer_updates_all_scopes_in_place_and_enforces_revocations() {
    use std::time::Duration;

    let fixture = super::Fixture::new();
    let client_hash = fixture.identity("edge").hash.clone();
    let server_hash = fixture.identity("local").hash.clone();
    let far = kio::clock::Wall::now() + Duration::from_secs(3600);

    // Server runs with kixel enabled on its relay, while its admission policy
    // starts with kixel = false so we also exercise the false -> true transition.
    let mut server_cli = fixture.cli("local");
    server_cli.kixel = Some(true);
    let inbound = Endpoint {
        id: Some("edge".into()),
        cert_hashes: vec![crate::CertificateHash::Text(client_hash.clone())],
        publish: PrefixInput::One("pub-a".into()),
        subscribe: PrefixInput::One("sub-a".into()),
        dial: PrefixInput::One("svc-a".into()),
        accept: PrefixInput::One("acc-a".into()),
        push: PrefixInput::One("push-a".into()),
        listen: PrefixInput::One("lst-a".into()),
        ..Default::default()
    };
    server_cli.peers.push(inbound);
    let server_config = crate::test::resolve(server_cli);
    let mut initial_rules = server_config.policy.rules();
    initial_rules.kixel = false;
    initial_rules.deadlines.insert(client_hash.clone(), far);
    server_config.policy.replace(initial_rules.clone());
    let server = super::start_node(server_config).await;

    // Client dials server with open outbound scopes so server's inbound policy is the gate.
    let mut client_cli = fixture.cli("edge");
    client_cli.kixel = Some(true);
    client_cli.peers.push(Endpoint {
        url: Some(format!("moql://localhost:{}/", server.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(server_hash)],
        publish: PrefixInput::One("".into()),
        subscribe: PrefixInput::One("".into()),
        dial: PrefixInput::One("".into()),
        accept: PrefixInput::One("".into()),
        push: PrefixInput::One("".into()),
        listen: PrefixInput::One("".into()),
        ..Default::default()
    });
    let client = super::start_node(crate::test::resolve(client_cli)).await;

    let (client_ids, client_reconnects) = connected_link_ids(&client.peers).await;
    assert_eq!(client_reconnects, 0);

    // Initial state: pub-a/sub-a work, tunnel svc-a is refused because policy started kixel: false.
    let _pub_a = client.origin.route("pub-a/1", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-a/1").await;
    let _sub_a = server.origin.route("sub-a/1", Default::default()).unwrap();
    wait_for_route(&client.origin, "sub-a/1").await;
    let _svc_a_acc = server
        .tunnels
        .as_ref()
        .unwrap()
        .accept(kixel_net::stream::Claim::new(
            kixel_net::Path::new("svc-a").unwrap(),
        ))
        .unwrap();
    assert!(
        client
            .tunnels
            .as_ref()
            .unwrap()
            .dial(
                kixel_net::stream::Dial::new(kixel_net::Path::new("svc-a").unwrap()),
                None
            )
            .await
            .is_err(),
        "tunnel must be refused while kixel: false"
    );
    drop(_svc_a_acc);

    // An enabled lease with no tunnel scopes survives disabling kixel, even
    // when the incoming static policy still lists all four directions.
    let mut empty = initial_rules.clone();
    empty.kixel = true;
    let peer = &mut empty.peers[0];
    peer.dial = Default::default();
    peer.accept = Default::default();
    peer.push = Default::default();
    peer.listen = Default::default();
    server.policy.replace(empty);
    server.policy.replace(initial_rules.clone());
    let _still_live = client
        .origin
        .route("pub-a/after-off", Default::default())
        .unwrap();
    wait_for_route(&server.origin, "pub-a/after-off").await;
    assert_eq!(
        connected_link_ids(&client.peers).await,
        (client_ids.clone(), 0)
    );

    // Step 1: flip kixel false -> true and widen publish/subscribe in place.
    let mut wide_rules = initial_rules.clone();
    wide_rules.kixel = true;
    wide_rules.peers[0].publish = prefixes(&["pub-a", "pub-b"]);
    wide_rules.peers[0].subscribe = prefixes(&["sub-a", "sub-b"]);
    server.policy.replace(wide_rules.clone());

    // All 6 newly added/enabled scopes succeed on the same accepted link (no reconnect).
    let _pub_b = client.origin.route("pub-b/1", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-b/1").await;
    let _sub_b = server.origin.route("sub-b/1", Default::default()).unwrap();
    wait_for_route(&client.origin, "sub-b/1").await;
    wait_for_tunnel_accept(
        client.tunnels.as_ref().unwrap(),
        server.tunnels.as_ref().unwrap(),
        "svc-a",
    )
    .await;
    wait_for_tunnel_accept(
        server.tunnels.as_ref().unwrap(),
        client.tunnels.as_ref().unwrap(),
        "acc-a",
    )
    .await;
    wait_for_push_deliver(
        client.push.as_ref().unwrap(),
        server.push.as_ref().unwrap(),
        "push-a",
        "push-a/1",
    )
    .await;
    wait_for_push_deliver(
        server.push.as_ref().unwrap(),
        client.push.as_ref().unwrap(),
        "lst-a",
        "lst-a/1",
    )
    .await;
    assert_eq!(
        connected_link_ids(&client.peers).await,
        (client_ids.clone(), 0)
    );

    // Step 2: replace all 6 scopes with *-c in place; *-c succeeds and *-a is refused.
    let mut replaced_rules = wide_rules.clone();
    replaced_rules.peers[0].publish = prefixes(&["pub-c"]);
    replaced_rules.peers[0].subscribe = prefixes(&["sub-c"]);
    replaced_rules.peers[0].dial = prefixes(&["svc-c"]);
    replaced_rules.peers[0].accept = prefixes(&["acc-c"]);
    replaced_rules.peers[0].push = prefixes(&["push-c"]);
    replaced_rules.peers[0].listen = prefixes(&["lst-c"]);
    server.policy.replace(replaced_rules.clone());

    let _pub_c = client.origin.route("pub-c/1", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-c/1").await;
    let _pub_a2 = client.origin.route("pub-a/2", Default::default()).unwrap();
    let _pub_c2 = client.origin.route("pub-c/2", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-c/2").await;
    assert!(
        server
            .origin
            .consume()
            .with_hidden(true)
            .request("pub-a/2", None)
            .await
            .is_err(),
        "removed publish scope pub-a must be refused"
    );

    let _sub_c = server.origin.route("sub-c/1", Default::default()).unwrap();
    wait_for_route(&client.origin, "sub-c/1").await;
    let _sub_a2 = server.origin.route("sub-a/2", Default::default()).unwrap();
    let _sub_c2 = server.origin.route("sub-c/2", Default::default()).unwrap();
    wait_for_route(&client.origin, "sub-c/2").await;
    assert!(
        client
            .origin
            .consume()
            .with_hidden(true)
            .request("sub-a/2", None)
            .await
            .is_err(),
        "removed subscribe scope sub-a must be refused"
    );

    let _old_svc = server
        .tunnels
        .as_ref()
        .unwrap()
        .accept(kixel_net::stream::Claim::new(
            kixel_net::Path::new("svc-a").unwrap(),
        ))
        .unwrap();
    wait_for_tunnel_accept(
        client.tunnels.as_ref().unwrap(),
        server.tunnels.as_ref().unwrap(),
        "svc-c",
    )
    .await;
    assert!(
        client
            .tunnels
            .as_ref()
            .unwrap()
            .dial(
                kixel_net::stream::Dial::new(kixel_net::Path::new("svc-a").unwrap()),
                None
            )
            .await
            .is_err(),
        "removed dial scope svc-a must be refused"
    );

    let _old_acc = client
        .tunnels
        .as_ref()
        .unwrap()
        .accept(kixel_net::stream::Claim::new(
            kixel_net::Path::new("acc-a").unwrap(),
        ))
        .unwrap();
    wait_for_tunnel_accept(
        server.tunnels.as_ref().unwrap(),
        client.tunnels.as_ref().unwrap(),
        "acc-c",
    )
    .await;
    assert!(
        server
            .tunnels
            .as_ref()
            .unwrap()
            .dial(
                kixel_net::stream::Dial::new(kixel_net::Path::new("acc-a").unwrap()),
                None
            )
            .await
            .is_err(),
        "removed accept scope acc-a must be refused"
    );

    let _old_push_listener = server
        .push
        .as_ref()
        .unwrap()
        .listen(moq_net::link::push::Claim::new(
            moq_net::Path::new("push-a").unwrap(),
        ))
        .unwrap();
    wait_for_push_deliver(
        client.push.as_ref().unwrap(),
        server.push.as_ref().unwrap(),
        "push-c",
        "push-c/1",
    )
    .await;
    let push_src = moq_net::broadcast::Info::new()
        .produce()
        .create_track("video", moq_net::track::Info::default())
        .unwrap();
    let old_push_res = client
        .push
        .as_ref()
        .unwrap()
        .publish(
            moq_net::link::push::Offer::new(
                moq_net::Path::new("push-a/2").unwrap(),
                push_src.name(),
            ),
            &push_src,
            None,
        )
        .await;
    if let Ok(pub_handle) = old_push_res {
        assert!(
            kio::clock::timeout(Duration::from_secs(10), pub_handle.closed())
                .await
                .expect("removed push close timeout")
                .is_err(),
            "removed push scope push-a must be refused"
        );
    }

    let _old_lst_listener = client
        .push
        .as_ref()
        .unwrap()
        .listen(moq_net::link::push::Claim::new(
            moq_net::Path::new("lst-a").unwrap(),
        ))
        .unwrap();
    wait_for_push_deliver(
        server.push.as_ref().unwrap(),
        client.push.as_ref().unwrap(),
        "lst-c",
        "lst-c/1",
    )
    .await;
    let old_lst_res = server
        .push
        .as_ref()
        .unwrap()
        .publish(
            moq_net::link::push::Offer::new(
                moq_net::Path::new("lst-a/2").unwrap(),
                push_src.name(),
            ),
            &push_src,
            None,
        )
        .await;
    if let Ok(pub_handle) = old_lst_res {
        assert!(
            kio::clock::timeout(Duration::from_secs(10), pub_handle.closed())
                .await
                .expect("removed listen close timeout")
                .is_err(),
            "removed listen scope lst-a must be refused"
        );
    }

    // Session stayed alive across the entire false -> true + full 6-scope replacement!
    assert_eq!(connected_link_ids(&client.peers).await, (client_ids, 0));
    super::stop_node(client).await;

    // Step 3: verify hard Forbidden revocations on direct mTLS sessions to server:
    // (a) kixel: false with active tunnel scopes, (b) peer.root change, (c) early leaf withdrawal.
    let edge_id = fixture.identity("edge");
    let cluster_url: url::Url = format!("https://localhost:{}/", server.cluster.port())
        .parse()
        .unwrap();

    // (a) kixel: false with active tunnel scopes revokes immediately with Unauthorized (Forbidden).
    server.policy.replace(replaced_rules.clone());
    let conn = mtls_client(&fixture.mesh.root, &edge_id.cert, &edge_id.key)
        .connect(cluster_url.clone())
        .await
        .expect("mTLS peer connect for kixel: false revocation");
    let mut kixel_off = replaced_rules.clone();
    kixel_off.kixel = false;
    server.policy.replace(kixel_off);
    // A stale renewal racing delivery of the close cannot revive this lease.
    server.policy.replace(replaced_rules.clone());
    let closed = kio::clock::timeout(Duration::from_secs(10), conn.closed())
        .await
        .expect("kixel: false revocation did not close peer");
    assert_closed_session_error(closed, moq_net::SessionError::Unauthorized);

    // (b) peer.root change revokes immediately with Unauthorized (Forbidden).
    let conn = mtls_client(&fixture.mesh.root, &edge_id.cert, &edge_id.key)
        .connect(cluster_url.clone())
        .await
        .expect("mTLS peer connect for root change revocation");
    let mut root_changed = replaced_rules.clone();
    root_changed.peers[0].root = Some("other-root".into());
    server.policy.replace(root_changed);
    let closed = kio::clock::timeout(Duration::from_secs(10), conn.closed())
        .await
        .expect("peer.root change did not close peer");
    assert_closed_session_error(closed, moq_net::SessionError::Unauthorized);

    // (c) early leaf withdrawal before expiry revokes immediately with Unauthorized (Forbidden).
    server.policy.replace(replaced_rules.clone());
    let conn = mtls_client(&fixture.mesh.root, &edge_id.cert, &edge_id.key)
        .connect(cluster_url)
        .await
        .expect("mTLS peer connect for early withdrawal revocation");
    let mut withdrawn = replaced_rules;
    let replacement_hash = fixture.identity("upstream").hash.clone();
    withdrawn.peers[0].cert_hashes = [replacement_hash.clone()].into_iter().collect();
    withdrawn.deadlines.clear();
    withdrawn.deadlines.insert(replacement_hash, far);
    server.policy.replace(withdrawn);
    let closed = kio::clock::timeout(Duration::from_secs(10), conn.closed())
        .await
        .expect("early leaf withdrawal did not close peer");
    assert_closed_session_error(closed, moq_net::SessionError::Unauthorized);

    super::stop_node(server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_accepted_peer_updates_scopes_across_natural_expiry_rotation() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use std::time::Duration;

    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mint = |name: &str, lifetime: Duration| {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(["localhost".to_owned()]).unwrap();
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.not_after = time::OffsetDateTime::now_utc() + lifetime;
        let cert = params.signed_by(&key, &issuer).unwrap();
        let pem = cert.pem();
        let cert_path = dir.path().join(format!("{name}.pem"));
        let key_path = dir.path().join(format!("{name}.key"));
        std::fs::write(&cert_path, &pem).unwrap();
        std::fs::write(
            &key_path,
            pem::encode(&pem::Pem::new("PRIVATE KEY", key.serialized_der())),
        )
        .unwrap();
        let hash = moq_tokio::tls::Certificates::from_pem(pem.as_bytes())
            .unwrap()
            .fingerprints()[0]
            .clone();
        (cert_path, key_path, hash, params.not_after)
    };

    let (srv_cert, srv_key, _srv_hash, _) = mint("server", Duration::from_secs(3600));
    let (old_cert, old_key, old_hash, old_expiry) = mint("client-old", Duration::from_secs(2));
    let (_new_cert, _new_key, new_hash, _) = mint("client-new", Duration::from_secs(3600));

    let cli = crate::Cli {
        listen: Some("127.0.0.1:0".into()),
        listen_cert: Some(srv_cert.clone()),
        listen_key: Some(srv_key.clone()),
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec![ca_path.clone()],
        peer_cert: Some(srv_cert),
        peer_key: Some(srv_key),
        kixel: Some(true),
        peers: vec![Endpoint {
            id: Some("edge".into()),
            cert_hashes: vec![crate::CertificateHash::Text(old_hash.clone())],
            publish: PrefixInput::One("pub-old".into()),
            subscribe: PrefixInput::One("sub-old".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = super::start_node(crate::test::resolve(cli)).await;

    let pub_origin = moq_tokio::origin::spawn();
    let cluster_url: url::Url = format!("https://localhost:{}/", server.cluster.port())
        .parse()
        .unwrap();
    let conn = mtls_client(&ca_path, &old_cert, &old_key)
        .with_publisher(pub_origin.consume())
        .connect(cluster_url)
        .await
        .expect("short-lived peer connect");
    let _old_route = pub_origin.route("pub-old/1", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-old/1").await;

    // Install the replacement cert alongside the old leaf before natural expiry
    // so the live lease's deadline extends to the replacement cert.
    let far = kio::clock::Wall::now() + Duration::from_secs(3600);
    let mut overlap = server.policy.rules();
    overlap.peers[0].cert_hashes.insert(new_hash.clone());
    overlap.deadlines.insert(
        old_hash,
        kio::clock::Wall::UNIX_EPOCH + Duration::from_secs(old_expiry.unix_timestamp() as u64),
    );
    overlap.deadlines.insert(new_hash.clone(), far);
    server.policy.replace(overlap);

    // Wait past the leaf's natural expiry, then rotate cert_hashes to ONLY new_hash
    // while simultaneously updating publish scope from pub-old -> pub-new.
    let after = std::time::UNIX_EPOCH + Duration::from_secs(old_expiry.unix_timestamp() as u64 + 1);
    if let Ok(wait) = after.duration_since(std::time::SystemTime::now()) {
        tokio::time::sleep(wait).await;
    }
    let mut rules = server.policy.rules();
    rules.peers[0].cert_hashes = [new_hash.clone()].into_iter().collect();
    rules.peers[0].publish = prefixes(&["pub-new"]);
    rules.deadlines.clear();
    rules.deadlines.insert(new_hash, far);
    server.policy.replace(rules);

    assert!(
        conn.connected(),
        "naturally expired peer must stay connected on rotation"
    );
    let _allowed_new = pub_origin.route("pub-new/1", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-new/1").await;
    let _denied_old = pub_origin.route("pub-old/2", Default::default()).unwrap();
    let _allowed_new2 = pub_origin.route("pub-new/2", Default::default()).unwrap();
    wait_for_route(&server.origin, "pub-new/2").await;
    assert!(
        server
            .origin
            .consume()
            .with_hidden(true)
            .request("pub-old/2", None)
            .await
            .is_err(),
        "removed publish scope pub-old must be refused after rotation update"
    );

    conn.close().await.unwrap();
    super::stop_node(server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_jwt_hidden_publish_exclusion_and_in_band_refresh_on_real_node() {
    use std::time::Duration;

    let fixture = super::Fixture::new();
    let node = super::start_node(crate::test::resolve(fixture.cli("local"))).await;

    let connect_pub = |claims: &Claims, dial_path: &str| {
        let jwt = fixture.signing.sign(claims).unwrap();
        let client = super::tenant_client(&fixture.mesh.root, &jwt);
        let url: url::Url = format!("https://localhost:{}/{dial_path}", node.public.port())
            .parse()
            .unwrap();
        let origin = moq_tokio::origin::spawn();
        async move {
            let conn = kio::clock::timeout(
                Duration::from_secs(10),
                client.with_publisher(origin.consume()).connect(url),
            )
            .await
            .expect("client connect timeout")
            .expect("client connect");
            (conn, origin)
        }
    };

    // 1. Wildcard publish: [""] and collapsed mixed covering ["", ".kixel/node/edge"]
    // both refuse hidden publishes (.kixel/node/edge and .stats/node) while allowing non-hidden.
    for (label, publish) in [
        ("wildcard", prefixes(&[""])),
        ("collapsed-covering", prefixes(&["", ".kixel/node/edge"])),
    ] {
        let claims = Claims::default().with_root("org").with_publish(publish);
        let (conn, origin) = connect_pub(&claims, "org").await;
        let _hidden_kixel = origin
            .route(".kixel/node/edge", Default::default())
            .unwrap();
        let _hidden_stats = origin.route(".stats/node", Default::default()).unwrap();
        let sentinel = format!("cam/{label}");
        let _allowed = origin.route(&sentinel, Default::default()).unwrap();
        wait_for_route(&node.origin, &format!("org/{sentinel}")).await;
        for forbidden in ["org/.kixel/node/edge", "org/.stats/node"] {
            assert!(
                node.origin
                    .consume()
                    .with_hidden(true)
                    .request(forbidden, None)
                    .await
                    .is_err(),
                "{label}: hidden publish {forbidden} must be refused"
            );
        }
        conn.close().await.unwrap();
    }

    // 2. Non-covering mixed ["cam", ".kixel/node/edge"] allows both cam and .kixel/node/edge,
    // while refusing cam/.secret and .stats/node.
    {
        let claims = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&["cam", ".kixel/node/edge"]));
        let (conn, origin) = connect_pub(&claims, "org").await;
        let _secret = origin.route("cam/.secret", Default::default()).unwrap();
        let _stats = origin.route(".stats/node", Default::default()).unwrap();
        let _kixel = origin
            .route(".kixel/node/edge", Default::default())
            .unwrap();
        let _cam = origin.route("cam/ok", Default::default()).unwrap();
        wait_for_route(&node.origin, "org/.kixel/node/edge").await;
        wait_for_route(&node.origin, "org/cam/ok").await;
        for forbidden in ["org/cam/.secret", "org/.stats/node"] {
            assert!(
                node.origin
                    .consume()
                    .with_hidden(true)
                    .request(forbidden, None)
                    .await
                    .is_err(),
                "mixed non-covering token must refuse {forbidden}"
            );
        }
        conn.close().await.unwrap();
    }

    // 3. Standalone explicit root: "org", publish: [".kixel/node/edge"] succeeds.
    {
        let claims = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&[".kixel/node/edge"]));
        let (conn, origin) = connect_pub(&claims, "org").await;
        let _kixel = origin
            .route(".kixel/node/edge", Default::default())
            .unwrap();
        wait_for_route(&node.origin, "org/.kixel/node/edge").await;
        conn.close().await.unwrap();
    }

    // 4. Root-scoped root: "org/.kixel/node/edge", publish: [""] succeeds on the report
    // itself while refusing nested hidden paths beneath it.
    {
        let claims = Claims::default()
            .with_root("org/.kixel/node/edge")
            .with_publish(prefixes(&[""]));
        let (conn, origin) = connect_pub(&claims, "org/.kixel/node/edge").await;
        let _nested_hidden = origin.route(".secret", Default::default()).unwrap();
        let _report = origin.route("", Default::default()).unwrap();
        wait_for_route(&node.origin, "org/.kixel/node/edge").await;
        assert!(
            node.origin
                .consume()
                .with_hidden(true)
                .request("org/.kixel/node/edge/.secret", None)
                .await
                .is_err(),
            "root-scoped token must still refuse hidden paths beneath its root"
        );
        conn.close().await.unwrap();
    }

    // 4b. Dialing hidden paths directly with wildcard, non-hidden, or root-scoped
    // tokens must not bypass publish.exclude_hidden.
    {
        let wildcard = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&[""]));
        let cam_only = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&["cam"]));
        let rooted = Claims::default()
            .with_root("org/.kixel/node/edge")
            .with_publish(prefixes(&[""]));
        for (claims, dial_path) in [
            (&wildcard, "org/.kixel/node/edge"),
            (&wildcard, "org/.kixel"),
            (&wildcard, "org/.stats/node"),
            (&cam_only, "org/cam/.secret"),
            (&rooted, "org/.kixel/node/edge/.secret"),
        ] {
            let jwt = fixture.signing.sign(claims).unwrap();
            let client = super::tenant_client(&fixture.mesh.root, &jwt);
            let url: url::Url = format!("https://localhost:{}/{dial_path}", node.public.port())
                .parse()
                .unwrap();
            expect_session_error(client, url, moq_net::SessionError::Unauthorized).await;
        }

        // Wildcard publish+subscribe dialing /org/.stats/node is refused for a publisher-only
        // role, and when connected bidirectionally stays admitted for subscribe only and
        // cannot publish onto org/.stats/node.
        let wild_both = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&[""]))
            .with_subscribe(prefixes(&[""]));
        let wild_both_jwt = fixture.signing.sign(&wild_both).unwrap();
        let pub_only_origin = moq_tokio::origin::spawn();
        let pub_only_client = super::tenant_client(&fixture.mesh.root, &wild_both_jwt)
            .with_publisher(pub_only_origin.consume());
        let stats_url: url::Url =
            format!("https://localhost:{}/org/.stats/node", node.public.port())
                .parse()
                .unwrap();
        expect_session_error(
            pub_only_client,
            stats_url.clone(),
            moq_net::SessionError::Unauthorized,
        )
        .await;

        let bidir_pub = moq_tokio::origin::spawn();
        let bidir_sub = moq_tokio::origin::spawn();
        let bidir_client = super::tenant_client(&fixture.mesh.root, &wild_both_jwt)
            .with_publisher(bidir_pub.consume())
            .with_subscriber(bidir_sub);
        let conn = kio::clock::timeout(Duration::from_secs(10), bidir_client.connect(stats_url))
            .await
            .expect("bidir connect timeout")
            .expect("bidir subscribe-only session must connect");
        let _spoof = bidir_pub.route("", Default::default()).unwrap();
        let round_trip = conn.auth().add(wild_both_jwt).expect("add same JWT");
        kio::clock::timeout(Duration::from_secs(10), round_trip.answered())
            .await
            .expect("round-trip timeout")
            .expect("same-token refresh on subscribe-only session must succeed");
        assert!(
            node.origin
                .consume()
                .with_hidden(true)
                .request("org/.stats/node", None)
                .await
                .is_err(),
            "wildcard publish+subscribe dialing /org/.stats/node must not publish org/.stats/node"
        );
        conn.close().await.unwrap();
    }

    // 5. In-band JWT refresh widening publish: ["cam"] -> ["cam", "mic"] succeeds in place
    // without closing the session because exclude_hidden stays constant [""].
    {
        let initial = Claims::default()
            .with_root("org")
            .with_publish(prefixes(&["cam"]));
        let (conn, origin) = connect_pub(&initial, "org").await;
        let _cam = origin.route("cam/live", Default::default()).unwrap();
        wait_for_route(&node.origin, "org/cam/live").await;

        let refreshed = fixture
            .signing
            .sign(
                &Claims::default()
                    .with_root("org")
                    .with_publish(prefixes(&["cam", "mic"])),
            )
            .unwrap();
        let attach = conn.auth().add(refreshed).expect("add refreshed JWT");
        kio::clock::timeout(Duration::from_secs(10), attach.answered())
            .await
            .expect("refresh answer timeout")
            .expect("in-band JWT refresh widening publish must succeed in place");
        assert!(
            conn.connected(),
            "session must remain open after in-band refresh"
        );

        let _mic = origin.route("mic/live", Default::default()).unwrap();
        wait_for_route(&node.origin, "org/mic/live").await;
        conn.close().await.unwrap();
    }

    super::stop_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_and_peer_refusals_report_structured_session_errors_on_real_node() {
    let fixture = super::Fixture::new();
    let revoked_id = fixture.identity("revoked");
    let mut cli = fixture.cli("local");
    cli.revoked_certs.insert(revoked_id.hash.clone());
    let node = super::start_node(crate::test::resolve(cli)).await;

    let public_url: url::Url = format!("https://localhost:{}/tenant-a", node.public.port())
        .parse()
        .unwrap();
    let cluster_url: url::Url = format!("https://localhost:{}/", node.cluster.port())
        .parse()
        .unwrap();

    // Expired client JWT -> SessionError::Expired.
    let expired = fixture
        .signing
        .sign(
            &Claims::default()
                .with_root("tenant-a")
                .with_subscribe([Prefix::all()])
                .with_expires(kio::clock::Wall::UNIX_EPOCH),
        )
        .unwrap();
    expect_session_error(
        super::tenant_client(&fixture.mesh.root, &expired),
        public_url.clone(),
        moq_net::SessionError::Expired,
    )
    .await;

    // Malformed client JWT -> SessionError::MalformedAuthToken.
    expect_session_error(
        super::tenant_client(&fixture.mesh.root, "not-a-jwt"),
        public_url.clone(),
        moq_net::SessionError::MalformedAuthToken,
    )
    .await;

    // Wrong-path client JWT -> SessionError::Unauthorized.
    let wrong_path = fixture
        .signing
        .sign(
            &Claims::default()
                .with_root("other-tenant")
                .with_subscribe([Prefix::all()]),
        )
        .unwrap();
    expect_session_error(
        super::tenant_client(&fixture.mesh.root, &wrong_path),
        public_url,
        moq_net::SessionError::Unauthorized,
    )
    .await;

    // Revoked mTLS peer -> SessionError::Unauthorized.
    expect_session_error(
        mtls_client(&fixture.mesh.root, &revoked_id.cert, &revoked_id.key),
        cluster_url,
        moq_net::SessionError::Unauthorized,
    )
    .await;

    super::stop_node(node).await;
}

#[tokio::test]
async fn signed_client_scopes_stay_inside_the_requested_subtree() {
    let fixture = super::Fixture::new();
    let mut cli = fixture.cli("edge");
    cli.kixel = Some(true);
    let node = super::start_node(crate::test::resolve(cli)).await;
    let claims = Claims::default()
        .with_root("tenant")
        .with_publish(prefixes(&["cam/upload", "camera"]))
        .with_subscribe(prefixes(&["cam/view", "camera"]))
        .with_push(prefixes(&["cam/send", "camera"]))
        .with_listen(prefixes(&["cam/receive", "camera"]));
    let jwt = fixture.signing.sign(&claims).unwrap();
    let request = |path: &str, kind| {
        let mut req = node.auth.request(Transport::Embedded, path);
        req.token = Some(Token::new(kind, jwt.clone()));
        req
    };
    for (path, kind) in [
        ("/tenant/cam", 1),
        ("/tenant/c", Token::OUT_OF_BAND),
        ("/tenant/camx", Token::OUT_OF_BAND),
        ("/tenants/cam", Token::OUT_OF_BAND),
    ] {
        assert!(
            matches!(
                node.auth.admit(request(path, kind)).await,
                Err(moq_relay::auth::Error::Refused(_))
            ),
            "{path}, kind {kind}"
        );
    }
    let lease = node
        .auth
        .admit(request("/tenant/cam", Token::OUT_OF_BAND))
        .await
        .unwrap();
    let grant = lease.granted();
    assert_eq!(grant.publish.path, prefixes(&["upload"]));
    assert_eq!(grant.subscribe.path, prefixes(&["view"]));
    assert_eq!(grant.push, prefixes(&["send"]));
    assert_eq!(grant.listen, prefixes(&["receive"]));
    drop(lease);
    super::stop_node(node).await;
}
