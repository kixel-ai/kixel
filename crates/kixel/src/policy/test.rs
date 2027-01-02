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
    let empty = engine::query_jwts(form_fields(Some("a=1&jwt=")));
    assert!(empty.present);
    assert!(empty.values.is_empty());
    let both = engine::query_jwts(form_fields(Some("a=1&jwt=one&jwt=two")));
    assert_eq!(both.values, ["one", "two"]);
}

/// Publish `policy`'s own rules again with new deadlines.
fn renew(policy: &Policy, deadlines: &[(&str, Wall)]) {
    let mut rules = policy.rules();
    rules.deadlines = deadlines
        .iter()
        .map(|(leaf, expires)| ((*leaf).to_owned(), *expires))
        .collect();
    policy.replace(rules);
}

fn closed(lease: &Consumer) -> std::task::Poll<Reason> {
    lease.poll_closed(&kio::Waiter::noop())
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
    // Admission normalizes the chain, so rules match whatever case TLS reports.
    let request = tls_request(&leaf, &[&leaf, &issuer.to_uppercase()]);
    let first = policy.admit(&request).unwrap();
    let second = policy.admit(&request).unwrap();
    drop(policy.admit(&request).unwrap());
    let unrelated = policy.admit(&tls_request(&other, &[])).unwrap();
    let expires = Wall::from_unix_secs(2_000_000_000);
    let other_expires = Wall::from_unix_secs(2_100_000_000);
    let controller = policy.clone();
    assert_eq!(first.grant().expires, None);
    assert_eq!(unrelated.grant().expires, None);
    renew(&controller, &[(&leaf, expires), (&other, other_expires)]);
    assert_eq!(first.grant().expires, Some(expires));
    assert_eq!(second.grant().expires, Some(expires));
    assert_eq!(unrelated.grant().expires, Some(other_expires));
    assert_eq!(policy.0.lock().unwrap().active.len(), 3);

    let mut rules = controller.rules();
    rules.revoked.insert(issuer);
    controller.replace(rules.clone());
    for lease in [&first, &second] {
        assert_eq!(closed(lease), std::task::Poll::Ready(Reason::Forbidden));
    }
    assert!(closed(&unrelated).is_pending());
    assert_eq!(policy.0.lock().unwrap().active.len(), 1);
    assert!(policy.admit(&request).is_err());

    // Repeating the revocation, or renewing the revoked leaf, touches no one else.
    controller.replace(rules.clone());
    let later = Wall::from_unix_secs(2_050_000_000);
    renew(&controller, &[(&leaf, later), (&other, other_expires)]);
    assert_eq!(first.grant().expires, Some(expires));
    assert_eq!(unrelated.grant().expires, Some(other_expires));
    assert!(closed(&unrelated).is_pending());
    assert!(policy.admit(&request).is_err());

    rules.peers.retain(|peer| peer.id != "edge-b");
    controller.replace(rules);
    assert_eq!(
        closed(&unrelated),
        std::task::Poll::Ready(Reason::Forbidden)
    );
    assert!(policy.0.lock().unwrap().active.is_empty());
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
fn accepted_rotation_uses_the_snapshot_clock_even_after_rollback() {
    let leaf = "ab".repeat(32);
    let replacement = "cd".repeat(32);
    let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), true);
    let mut request = tls_request(&leaf, &[]);
    let expired_at_plan = Wall::now() + Duration::from_hours(1);
    request.tls.as_mut().unwrap().expires = Some(expired_at_plan);
    let lease = policy.admit(&request).unwrap();
    let mut rules = policy.rules();
    rules.peers[0].cert_hashes = [replacement.clone()].into();
    let end = expired_at_plan + Duration::from_hours(1);
    rules.deadlines.insert(replacement, end);
    policy.replace_at(rules, expired_at_plan);
    assert!(closed(&lease).is_pending());
    assert_eq!(lease.grant().expires, Some(end));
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
    renew(&policy, &[(&leaf, expires)]);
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
    renew(&policy, &[(&leaf, expires)]);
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
        prop_assert_eq!(policy.0.lock().unwrap().active.len(), 1);
        let mut rules = policy.rules();
        rules.deadlines.insert(leaf.clone(), deadline);
        rules.revoked.insert(leaf.clone());
        policy.replace(rules);
        prop_assert_eq!(closed(&lease), std::task::Poll::Ready(Reason::Forbidden));
        prop_assert!(policy.0.lock().unwrap().active.is_empty());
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

#[test]
fn signed_rates_survive_rebasing_in_their_original_directions() {
    moq_tokio::crypto::install_default();
    let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let policy = Policy::new(
        Some(key.verifying().unwrap()),
        vec![],
        BTreeSet::new(),
        false,
    );
    let publish = moq_auth::Rate::from_bps(8000).unwrap();
    let subscribe = moq_auth::Rate::MAX;
    let claims = Claims::default()
        .with_root("room")
        .with_publish(prefixes(&["cam/upload"]))
        .with_subscribe(prefixes(&["cam/view"]))
        .with_publish_rate(publish)
        .with_subscribe_rate(subscribe);
    let mut request = moq_auth::Request::new("client", Transport::Quic, "/room/cam");
    request.query = Some(format!("jwt=&j%77t={}", key.sign(&claims).unwrap()));
    let grant = policy.admit(&request).unwrap().grant();
    assert_eq!(grant.publish.path, prefixes(&["upload"]));
    assert_eq!(grant.subscribe.path, prefixes(&["view"]));
    assert_eq!(grant.publish.rate, Some(publish));
    assert_eq!(grant.subscribe.rate, Some(subscribe));
}

// Generate replacements over a live cohort. Every round re-opens the
// original policy and admits another lease, so revocations are permanent
// even when a later snapshot would allow the same leaf again.
proptest! {
    #[test]
    fn replacement_histories_match_live_leases(
        changes in prop::collection::vec((0u8..16, any::<u64>(), any::<bool>()), 2..20),
    ) {
        let leaf = "ab".repeat(32);
        let issuer = "cd".repeat(32);
        let rotated = "ef".repeat(32);
        let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), true);
        let mut base = policy.rules();
        base.tier = Some("edge".into());
        let far = wall(u64::MAX);
        base.deadlines.insert(leaf.clone(), far);
        let mut leases = Vec::new();
        for (change, end, disconnect) in changes {
            policy.replace(base.clone());
            let mut request = tls_request(&leaf, &[&leaf, &issuer.to_uppercase()]);
            let expiry = match end % 3 {
                0 => None,
                1 => Some(Wall::UNIX_EPOCH),
                _ => Some(far),
            };
            request.tls.as_mut().unwrap().expires = expiry;
            let new = policy.admit(&request).unwrap();
            leases.push((new, expiry, true));
            if disconnect {
                let at = end as usize % leases.len();
                leases.remove(at);
            }

            let mut rules = base.clone();
            rules.deadlines.insert(leaf.clone(), wall(end));
            let peer = &mut rules.peers[0];
            match change {
                0 => { rules.revoked.insert(issuer.clone()); }
                1 => { rules.revoked.insert(leaf.clone()); }
                2 => peer.id = "other".into(),
                3 => peer.root = None,
                4 => peer.push = prefixes(&["other"]),
                5 => peer.listen = prefixes(&["other"]),
                6 => peer.dial = prefixes(&["other"]),
                7 => peer.accept = prefixes(&["other"]),
                8 => rules.deadlines.clear(),
                9 | 10 => {
                    peer.cert_hashes = [rotated.clone()].into();
                    rules.deadlines.insert(rotated.clone(), wall(end));
                }
                // Replacement historically compares the raw directional scopes.
                // Control clears them when disabling kixel. Changing the flag
                // alone, publish or subscribe doesn't alter a live grant.
                11 => rules.kixel = false,
                12 => peer.publish = prefixes(&["other"]),
                13 => peer.subscribe = prefixes(&["other"]),
                14 => {
                    peer.cert_hashes.insert(rotated.clone());
                    rules.deadlines.insert(rotated.clone(), far);
                }
                _ => {}
            }
            policy.replace(rules);
            for (new, expiry, live) in &mut leases {
                *live &= match change {
                    0..=8 => false,
                    9 | 10 => *expiry == Some(Wall::UNIX_EPOCH),
                    _ => true,
                };
                if *live {
                    let expected = if change == 14 { u64::MAX } else { end };
                    prop_assert!(closed(new).is_pending());
                    prop_assert_eq!(new.grant().publish.path, prefixes(&["pub"]));
                    prop_assert_eq!(new.grant().subscribe.path, prefixes(&["sub"]));
                    prop_assert_eq!(new.grant().dial, prefixes(&["dial"]));
                    prop_assert_eq!(new.grant().expires, Some(wall(expected.min(i64::MAX as u64))));
                } else {
                    prop_assert_eq!(closed(new), std::task::Poll::Ready(Reason::Forbidden));
                }
            }
            prop_assert_eq!(policy.0.lock().unwrap().active.len(), leases.iter().filter(|lease| lease.2).count());
            prop_assert_eq!(policy.admit(&request).is_ok(), !matches!(change, 0 | 1 | 9 | 10));
        }
    }

    #[test]
    fn token_sources_agree_on_connect_and_refresh(
        attached in any::<bool>(), setup in 0..5u8, query in 0..6u8,
    ) {
        moq_tokio::crypto::install_default();
        let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
        let policy = Policy::new(Some(key.verifying().unwrap()), vec![], BTreeSet::new(), true);
        let claims = Claims::default().with_publish([moq_auth::Prefix::all()]);
        let jwt = key.sign(&claims).unwrap();
        let other = key.sign(&claims.with_root("room/cam")).unwrap();
        let mut req = moq_auth::Request::new("client", Transport::Quic, "/room");
        req.query = match query {
            0 => None,
            1 => Some("jwt=&jwt".into()),
            2 => Some(format!("jwt={jwt}")),
            3 => Some(format!("jwt={other}")),
            4 => Some(format!("jwt={jwt}&%6Awt={jwt}")),
            _ => Some(format!("jwt=&%6A%77t={}&x=+", jwt.replace('.', "%2e"))),
        };
        req.token = match setup {
            0 => None,
            1 => Some(Token::new(Token::OUT_OF_BAND, jwt)),
            2 => Some(Token::new(Token::OUT_OF_BAND, other)),
            3 => Some(Token::new(1, jwt)),
            _ => Some(Token::new(Token::OUT_OF_BAND, vec![0xff])),
        };
        let grant = policy.decide(&req, attached).ok().map(|lease| lease.grant());
        let source = if attached || query < 2 { setup } else if query == 4 { 0 } else {
            let value = if query == 3 { 2 } else { 1 };
            if setup == 0 || setup == value { value } else { 0 }
        };
        let expected = match source {
            1 => Some(prefixes(&[""])),
            2 => Some(prefixes(&["cam"])),
            _ => None,
        };
        prop_assert_eq!(grant.map(|g| g.publish.path), expected);
    }

    #[test]
    fn signed_path_projection_matches_moq_auth(
        root in prop::sample::select(vec!["", "a", "a/b", "ab", r"a\/b", r"a\\", "é"]),
        path in prop::sample::select(vec!["", "/", "a", "//a/", "/a/b", "ab", "a//b/c", r"a\/b", r"a\", r"a\\/b", "é/b"]),
        scopes in prop::array::uniform4(prop::sample::select(vec!["", "a", "a/b", "b", "b/c", r"a\/b", "é"])),
        enabled in any::<bool>(),
    ) {
        moq_tokio::crypto::install_default();
        let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
        let policy = Policy::new(Some(key.verifying().unwrap()), vec![], BTreeSet::new(), enabled);
        let claims = Claims::default().with_root(root)
            .with_publish(prefixes(&scopes[0..1]))
            .with_subscribe(prefixes(&scopes[1..2]))
            .with_push(prefixes(&scopes[2..3]))
            .with_listen(prefixes(&scopes[3..4]))
            .with_expires(Wall::from_unix_secs(4_000_000_000));
        let mut req = moq_auth::Request::new("client", Transport::Quic, path);
        req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&claims).unwrap()));
        let actual = policy.admit(&req).ok().map(|lease| lease.grant());
        let expected = claims.authorize(path).ok().map(|scope| {
            let mut grant = moq_auth::Grant::new(scope.publish, scope.subscribe);
            if enabled {
                grant.push = scope.push;
                grant.listen = scope.listen;
            }
            grant.expires = claims.expires;
            grant
        });
        prop_assert_eq!(actual, expected);
    }
}

#[test]
fn chain_must_start_at_the_normalized_leaf_and_be_valid_throughout() {
    let leaf = "ab".repeat(32);
    let display = format!(" SHA256:{} ", leaf.to_uppercase());
    let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), false);
    assert!(policy.admit(&tls_request(&display, &[&leaf])).is_ok());
    assert!(policy.admit(&tls_request("malformed", &[&leaf])).is_err());
    assert!(
        policy
            .admit(&tls_request(&leaf, &[&"cd".repeat(32), &leaf]))
            .is_err()
    );
    assert!(
        policy
            .admit(&tls_request(&leaf, &[&display, "malformed"]))
            .is_err()
    );
}

#[test]
fn disabled_push_still_checks_rooted_prefix_limits() {
    let policy = Policy::new(None, vec![], BTreeSet::new(), false);
    for root in [
        "a/".repeat(moq_net::Path::MAX_PARTS - 1) + "a",
        "a".repeat(moq_net::Path::MAX_BYTES),
    ] {
        let claims = Claims::default()
            .with_root(root)
            .with_publish([moq_auth::Prefix::all()])
            .with_push(prefixes(&["cam"]));
        assert!(claims.authorize("/").is_err());
        let state = policy.0.lock().unwrap();
        assert_eq!(
            engine::admit_client(&state.engine, verified(&claims), ""),
            Err(Refusal::Path)
        );
    }
}

#[test]
fn explicit_kixel_subscribe_paths_are_reserved_for_clients_and_peers() {
    moq_tokio::crypto::install_default();
    let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let leaf = "ab".repeat(32);

    // Client JWTs requesting explicit .kixel subscribe paths are refused when
    // no other scope remains, and stripped when sibling scopes exist.
    let policy = Policy::new(
        Some(key.verifying().unwrap()),
        vec![],
        BTreeSet::new(),
        true,
    );
    for (root, path, subscribe) in [
        ("", "/", ".kixel"),
        ("", "/", ".kixel/node/a"),
        ("project", "/project", ".kixel"),
        ("project", "/project", ".kixel/node/a"),
        ("", "/", "project/.kixel/node/a"),
        ("", "/", "a/b/.kixel"),
        ("project", "/project", r"a\\/.kixel"),
        (".kixel", "/.kixel", ""),
        ("project/.kixel", "/project/.kixel", ""),
        ("project/.kixel", "/project", "node/a"),
        ("project", "/project/.kixel/node/a", ""),
        ("", "/.kixel/node/a", ""),
    ] {
        let claims = Claims::default()
            .with_root(root)
            .with_subscribe(prefixes(&[subscribe]));
        let mut req = moq_auth::Request::new("client", Transport::Quic, path);
        req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&claims).unwrap()));
        assert!(
            policy.admit(&req).is_err(),
            "expected refusal for root={root:?} path={path:?} subscribe={subscribe:?}"
        );
    }

    // Sibling non-.kixel subscribe prefixes survive stripping, while .kixel is removed.
    let mixed = Claims::default()
        .with_root("project")
        .with_subscribe(prefixes(&["cam", ".kixel/node/a", "sub/.kixel"]));
    let mut req = moq_auth::Request::new("client", Transport::Quic, "/project");
    req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&mixed).unwrap()));
    let grant = policy.admit(&req).unwrap().grant();
    assert_eq!(grant.subscribe.path, prefixes(&["cam"]));

    // Uplink JWT publish grants targeting .kixel/node/<id> remain allowed.
    let uplink = Claims::default()
        .with_root("project")
        .with_publish(prefixes(&[".kixel/node/edge"]))
        .with_subscribe(prefixes(&[".kixel/node/other"]));
    let mut req = moq_auth::Request::new("client", Transport::Quic, "/project");
    req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&uplink).unwrap()));
    let grant = policy.admit(&req).unwrap().grant();
    assert_eq!(grant.publish.path, prefixes(&[".kixel/node/edge"]));
    assert!(grant.subscribe.path.is_empty());

    // Non-.kixel segments (including escaped slash inside a single segment) stay allowed.
    for safe in [r"a\/.kixel", ".kixel2", "x.kixel", "cam"] {
        let claims = Claims::default()
            .with_root("project")
            .with_subscribe(prefixes(&[safe]));
        let mut req = moq_auth::Request::new("client", Transport::Quic, "/project");
        req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&claims).unwrap()));
        let grant = policy.admit(&req).unwrap().grant();
        assert_eq!(grant.subscribe.path, prefixes(&[safe]), "safe={safe:?}");
    }

    // mTLS peers strip .kixel subscribe prefixes and strip all subscribe under a .kixel root,
    // without disturbing publish grants.
    let mut peer = peer_admission(&leaf);
    peer.publish = prefixes(&[".kixel/node/edge"]);
    peer.subscribe = prefixes(&["cam", ".kixel", ".kixel/node/a", "sub/.kixel/x"]);
    let policy = Policy::new(None, vec![peer], BTreeSet::new(), true);
    let grant = policy.admit(&tls_request(&leaf, &[])).unwrap().grant();
    assert_eq!(grant.publish.path, prefixes(&[".kixel/node/edge"]));
    assert_eq!(grant.subscribe.path, prefixes(&["cam"]));

    let mut inherited = peer_admission(&leaf);
    inherited.root = None;
    inherited.subscribe = prefixes(&["node/edge"]);
    let policy = Policy::new(None, vec![inherited], BTreeSet::new(), true);
    let mut request = tls_request(&leaf, &[]);
    assert_eq!(
        policy.admit(&request).unwrap().grant().subscribe.path,
        prefixes(&["node/edge"])
    );
    request.path = "/project/.kixel".into();
    assert!(
        policy
            .admit(&request)
            .unwrap()
            .grant()
            .subscribe
            .path
            .is_empty()
    );

    let mut rooted = peer_admission(&leaf);
    rooted.root = Some("project/.kixel".into());
    rooted.subscribe = prefixes(&[""]);
    let policy = Policy::new(None, vec![rooted], BTreeSet::new(), true);
    let grant = policy.admit(&tls_request(&leaf, &[])).unwrap().grant();
    assert!(grant.subscribe.path.is_empty());
}

impl Policy {
    pub(crate) fn assert_live_grant(&self, deadline: Wall) {
        let state = self.0.lock().unwrap();
        assert_eq!(state.active.len(), 1);
        let handle = state.active.values().next().unwrap();
        assert!(handle.live());
        assert_eq!(handle.grant.expires, Some(deadline));
    }

    // Preserve the remaining lifetime on the relay's host clock. Keep the
    // peer listed and its lease live so the relay has to enforce expiry.
    pub(crate) fn project_grant(&self, now: Wall, deadline: Wall) -> Wall {
        self.assert_live_grant(deadline);
        let mut rules = self.rules();
        assert_eq!(rules.deadlines.len(), 1);
        let end = rules.deadlines.values_mut().next().unwrap();
        assert_eq!(*end, deadline);
        let projected = Wall::now() + deadline.checked_duration_since(now).unwrap();
        *end = projected;
        self.replace_at(rules, now);
        projected
    }
}
