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
