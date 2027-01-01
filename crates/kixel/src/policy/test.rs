use super::*;
use crate::test::{prefixes, tls_request};
use moq_auth::{Algorithm, Claims, Event, SigningKey, Token, Transport};
use proptest::prelude::*;

fn peer_admission(leaf: &str) -> PeerAdmission {
    PeerAdmission {
        id: "edge-a".into(),
        root: Some("tenant-a".into()),
        cert_hashes: [leaf.into()].into_iter().collect(),
        publish: prefixes(&["pub"]),
        subscribe: prefixes(&["sub"]),
        push: prefixes(&["push"]),
        listen: prefixes(&["listen"]),
        dial: prefixes(&["dial"]),
        accept: prefixes(&["accept"]),
    }
}

#[test]
fn client_jwt_query_helpers_ignore_empty_values_but_detect_duplicates() {
    assert!(has_jwt_query(Some("jwt=")));
    assert_eq!(query_jwts(Some("a=1&jwt=one&jwt=two")), vec!["one", "two"]);
    assert_eq!(query_jwts(Some("a=1&jwt=")), Vec::<String>::new());
}

#[test]
fn overlapping_leases_renew_and_revoke_only_live_matches() {
    let leaf = "44".repeat(32);
    let other = "55".repeat(32);
    let issuer = "aa".repeat(32);
    let mut second = peer_admission(&other);
    second.id = "edge-b".into();
    let policy = Policy::new(
        None,
        vec![peer_admission(&leaf), second],
        BTreeSet::new(),
        true,
    );
    let request = tls_request(&leaf, &[&leaf, &issuer]);
    let first = policy.admit(&request).unwrap();
    let second = policy.admit(&request).unwrap();
    drop(policy.admit(&request).unwrap());
    let unrelated = policy.admit(&tls_request(&other, &[])).unwrap();
    let expires = Wall::from_unix_secs(2_000_000_000);
    let controller = policy.clone();
    assert!(
        controller
            .renew_matching(Some("edge-a"), Some("bad"), expires)
            .is_err()
    );
    assert!(
        controller
            .revoke_matching(Some("edge-a"), Some("bad"))
            .is_err()
    );
    assert_eq!(first.grant().expires, None);
    controller
        .renew_matching(Some("edge-a"), None, expires)
        .unwrap();
    assert_eq!(first.grant().expires, Some(expires));
    assert_eq!(second.grant().expires, Some(expires));
    assert_eq!(unrelated.grant().expires, None);
    assert_eq!(
        controller
            .revoke_matching(None, Some(&issuer.to_uppercase()))
            .unwrap(),
        2
    );
    for lease in [first, second] {
        assert_eq!(
            lease.poll_closed(&kio::Waiter::noop()),
            std::task::Poll::Ready(Reason::Forbidden)
        );
    }
    assert!(unrelated.poll_closed(&kio::Waiter::noop()).is_pending());
    assert!(policy.admit(&request).is_err());
    assert_eq!(controller.revoke_matching(None, Some(&issuer)).unwrap(), 0);
    controller
        .renew_matching(None, Some(&issuer), expires)
        .unwrap();
    assert_eq!(unrelated.grant().expires, None);
    assert_eq!(controller.revoke_matching(Some("edge-b"), None).unwrap(), 1);
    assert!(policy.admit(&tls_request(&other, &[])).is_err());
}

// Close a session synchronously from the wake triggered by an update.
struct Disconnect(Consumer);

impl std::task::Wake for Disconnect {
    fn wake(self: Arc<Self>) {
        self.0
            .clone()
            .close(Reason::Dropped, moq_auth::Bytes::default());
    }
}

#[test]
fn renewal_prunes_a_session_closed_before_its_update() {
    let leaf = "ab".repeat(32);
    let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), true);
    let request = tls_request(&leaf, &[]);
    let mut first = policy.admit(&request).unwrap();
    let second = policy.admit(&request).unwrap();
    let waiter = kio::Waiter::new(Arc::new(Disconnect(second.clone())).into());
    assert!(first.poll_changed(&waiter).is_pending());
    let expires = Wall::from_unix_secs(2_000_000_000);
    policy
        .renew_matching(Some("edge-a"), None, expires)
        .unwrap();
    assert_eq!(first.grant().expires, Some(expires));
    assert!(second.poll_closed(&kio::Waiter::noop()).is_ready());
    assert_eq!(second.grant().expires, None);
    assert_eq!(policy.0.lock().unwrap().active.len(), 1);
}

#[test]
fn renewal_prunes_a_session_that_closes_on_its_own_update() {
    let leaf = "ab".repeat(32);
    let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), true);
    let mut consumer = policy.admit(&tls_request(&leaf, &[])).unwrap();
    let waiter = kio::Waiter::new(Arc::new(Disconnect(consumer.clone())).into());
    assert!(consumer.poll_changed(&waiter).is_pending());
    let expires = Wall::from_unix_secs(2_000_000_000);
    policy.renew_matching(None, Some(&leaf), expires).unwrap();
    assert_eq!(consumer.grant().expires, Some(expires));
    assert!(consumer.poll_closed(&kio::Waiter::noop()).is_ready());
    assert!(policy.0.lock().unwrap().active.is_empty());
}

proptest! {
    #[test]
    fn peer_grants_are_bounded_by_identity_scopes_and_expiry(
        chain in prop::collection::vec("[0-9a-f]{64}", 1..=8),
        revoked in any::<prop::sample::Index>(),
        enabled in any::<bool>(),
        scopes in any::<[bool; 6]>(),
        ns in prop_oneof![Just(u64::MAX), any::<u64>()],
    ) {
        let leaf = &chain[0];
        let mut peer = peer_admission(leaf);
        for (allowed, scope) in scopes.into_iter().zip([&mut peer.publish, &mut peer.subscribe, &mut peer.dial,
            &mut peer.accept, &mut peer.push, &mut peer.listen]) {
            if !allowed {
                *scope = moq_net::Prefixes::new();
            }
        }
        let mut request = tls_request(leaf, &[]);
        let tls = request.tls.as_mut().unwrap();
        tls.chain = chain.iter().map(|hash| hash.to_uppercase()).collect();
        tls.expires = Some(Wall::UNIX_EPOCH + Duration::from_nanos(ns));

        let denied = Policy::new(None, vec![peer.clone()], [chain[revoked.index(chain.len())].clone()].into(), enabled);
        prop_assert!(denied.admit(&request).is_err());

        let policy = Policy::new(None, vec![peer.clone()], BTreeSet::new(), enabled);
        let lease = policy.admit(&request).unwrap();
        let grant = lease.grant();
        prop_assert_eq!(grant.link, Some(moq_auth::Link::Peer));
        prop_assert_eq!(grant.root, peer.root);
        prop_assert_eq!(grant.publish.path, peer.publish);
        prop_assert_eq!(grant.subscribe.path, peer.subscribe);
        for (actual, configured) in [(grant.dial, peer.dial), (grant.accept, peer.accept),
            (grant.push, peer.push), (grant.listen, peer.listen)] {
            prop_assert_eq!(actual, if enabled { configured } else { moq_net::Prefixes::new() });
        }
        let deadline = grant.expires.unwrap();
        prop_assert_eq!(deadline.checked_duration_since(Wall::UNIX_EPOCH).unwrap().as_nanos(),
                        u128::from(ns).min((1_u128 << 63) - 1));
        // Reconstruct AUTH_OK at a receiver ahead by up to half the clock range.
        let millis = deadline.saturating_duration_since(Wall::UNIX_EPOCH).as_millis() as u64;
        let receiver = Wall::UNIX_EPOCH + Duration::from_nanos(1 << 63);
        prop_assert!(receiver.checked_add(Duration::from_millis(millis)).is_some());

        request.query = Some("a=1&%6awt=".into());
        prop_assert!(policy.admit(&request).is_err());
        request.query = None;
        request.event = Event::Attach { auth: leaf.clone() };
        prop_assert!(policy.admit(&request).is_err());
        request.event = Event::Connect;
        request.token = Some(Token::new(Token::OUT_OF_BAND, leaf.clone()));
        prop_assert!(policy.admit(&request).is_err());
        prop_assert_eq!(policy.revoke_matching(None, Some(leaf)).unwrap(), 1);
    }

    #[test]
    fn signed_clients_never_gain_mesh_or_tunnel_rights(
        enabled in any::<bool>(), path in "[a-z]{1,12}", push in any::<bool>(), listen in any::<bool>(),
        attached in any::<bool>(), query in any::<bool>(),
    ) {
        moq_tokio::crypto::install_default();
        let signing = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
        let mut claims = Claims::default().with_subscribe([moq_auth::Prefix::all()]);
        if push { claims = claims.with_push([path.parse().unwrap()]); }
        if listen { claims = claims.with_listen([path.parse().unwrap()]); }
        let jwt = signing.sign(&claims).unwrap();
        let leaf = "ab".repeat(32);
        let policy = Policy::new(Some(signing.verifying().unwrap()), vec![peer_admission(&leaf)], BTreeSet::new(), enabled);
        let mut request = moq_auth::Request::new("client", Transport::Quic, format!("/{path}"));
        if attached { request.event = Event::Attach { auth: path.clone() }; }
        if query { request.query = Some(format!("jwt={jwt}")); }
        if attached || !query { request.token = Some(Token::new(Token::OUT_OF_BAND, jwt)); }
        let grant = policy.admit(&request).unwrap().grant();
        prop_assert_eq!(grant.link, None);
        prop_assert!(grant.dial.is_empty() && grant.accept.is_empty());
        prop_assert_eq!(!grant.push.is_empty(), enabled && push);
        prop_assert_eq!(!grant.listen.is_empty(), enabled && listen);
        request.tls = Some(moq_auth::Peer::new("peer", leaf));
        prop_assert!(policy.admit(&request).is_err());
    }
}
