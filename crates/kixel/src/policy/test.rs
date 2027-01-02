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
                // Replacing rules with kixel: false while a live lease holds
                // active tunnel/push directions must revoke fail-closed.
                // Changing publish, subscribe, or directional scopes while
                // kixel: true updates the live grant in place.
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
                    0..=3 | 8 | 11 => false,
                    9 | 10 => *expiry == Some(Wall::UNIX_EPOCH),
                    _ => true,
                };
                if *live {
                    let expected = if change == 14 { u64::MAX } else { end };
                    let expected_scope = |selected, default: &str| {
                        prefixes(&[if selected { "other" } else { default }])
                    };
                    prop_assert!(closed(new).is_pending());
                    let grant = new.grant();
                    prop_assert_eq!(grant.publish.path, expected_scope(change == 12, "pub"));
                    prop_assert_eq!(grant.subscribe.path, expected_scope(change == 13, "sub"));
                    prop_assert_eq!(grant.push, expected_scope(change == 4, "push"));
                    prop_assert_eq!(grant.listen, expected_scope(change == 5, "listen"));
                    prop_assert_eq!(grant.dial, expected_scope(change == 6, "dial"));
                    prop_assert_eq!(grant.accept, expected_scope(change == 7, "accept"));
                    prop_assert_eq!(grant.expires, Some(wall(expected.min(i64::MAX as u64))));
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
            grant.publish.exclude_hidden = moq_auth::Prefixes::all();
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

#[test]
fn live_peer_updates_scopes_in_place_and_revokes_on_kixel_off_root_change_or_early_withdrawal() {
    let leaf = "44".repeat(32);
    let rotated = "55".repeat(32);
    let deadline = Wall::from_unix_secs(2_000_000_000);

    // Start with kixel = false: directions start empty even if configured.
    let policy = Policy::new(None, vec![peer_admission(&leaf)], BTreeSet::new(), false);
    let mut request = tls_request(&leaf, &[]);
    request.tls.as_mut().unwrap().expires = Some(Wall::UNIX_EPOCH);
    let lease = policy.admit(&request).unwrap();
    assert!(lease.grant().dial.is_empty());
    assert!(lease.grant().accept.is_empty());
    assert!(lease.grant().push.is_empty());
    assert!(lease.grant().listen.is_empty());

    // Flipping kixel false -> true updates tunnel/push scopes in place.
    let mut rules = policy.rules();
    rules.kixel = true;
    rules.deadlines.insert(leaf.clone(), deadline);
    policy.replace(rules.clone());
    assert!(closed(&lease).is_pending());
    assert_eq!(lease.grant().dial, prefixes(&["dial"]));
    assert_eq!(lease.grant().accept, prefixes(&["accept"]));
    assert_eq!(lease.grant().push, prefixes(&["push"]));
    assert_eq!(lease.grant().listen, prefixes(&["listen"]));

    // Natural expiry rotation combined with scope changes stays alive and filters .kixel subscribe.
    rules.peers[0].cert_hashes = [rotated.clone()].into();
    rules.deadlines.clear();
    rules.deadlines.insert(rotated.clone(), deadline);
    rules.peers[0].publish = prefixes(&["pub2"]);
    rules.peers[0].subscribe = prefixes(&["sub2", ".kixel/node/a"]);
    rules.peers[0].dial = prefixes(&["dial2"]);
    rules.peers[0].accept = prefixes(&["accept2"]);
    rules.peers[0].push = prefixes(&["push2"]);
    rules.peers[0].listen = prefixes(&["listen2"]);
    policy.replace(rules.clone());
    assert!(closed(&lease).is_pending());
    let grant = lease.grant();
    assert_eq!(grant.publish.path, prefixes(&["pub2"]));
    assert_eq!(grant.subscribe.path, prefixes(&["sub2"]));
    assert_eq!(grant.dial, prefixes(&["dial2"]));
    assert_eq!(grant.accept, prefixes(&["accept2"]));
    assert_eq!(grant.push, prefixes(&["push2"]));
    assert_eq!(grant.listen, prefixes(&["listen2"]));
    assert_eq!(grant.expires, Some(deadline));

    // Flipping kixel true -> false while the lease now holds active tunnel/push
    // directions must immediately revoke with Forbidden (proving lease.directions
    // was updated during the false -> true transition).
    let mut off = rules.clone();
    off.kixel = false;
    policy.replace(off);
    assert_eq!(closed(&lease), std::task::Poll::Ready(Reason::Forbidden));

    // Narrowing tunnel/push directions to empty while kixel = true allows a later
    // kixel = false transition to stay alive in place.
    let mut empty_dirs = rules.clone();
    empty_dirs.peers[0].cert_hashes = [leaf.clone()].into();
    empty_dirs.deadlines.insert(leaf.clone(), deadline);
    policy.replace(empty_dirs.clone());
    let lease2 = policy.admit(&request).unwrap();
    empty_dirs.peers[0].dial = moq_net::Prefixes::new();
    empty_dirs.peers[0].accept = moq_net::Prefixes::new();
    empty_dirs.peers[0].push = moq_net::Prefixes::new();
    empty_dirs.peers[0].listen = moq_net::Prefixes::new();
    policy.replace(empty_dirs.clone());
    assert!(closed(&lease2).is_pending());
    empty_dirs.kixel = false;
    policy.replace(empty_dirs.clone());
    assert!(closed(&lease2).is_pending());
    assert!(lease2.grant().dial.is_empty());

    // Changing peer.root always revokes immediately with Forbidden.
    let mut root_change = empty_dirs.clone();
    root_change.peers[0].root = Some("tenant-b".into());
    policy.replace(root_change);
    assert_eq!(closed(&lease2), std::task::Poll::Ready(Reason::Forbidden));

    // Early leaf withdrawal before expiry revokes immediately with Forbidden.
    policy.replace(empty_dirs.clone());
    let mut unexpired = tls_request(&leaf, &[]);
    unexpired.tls.as_mut().unwrap().expires = Some(Wall::from_unix_secs(3_000_000_000));
    let lease3 = policy.admit(&unexpired).unwrap();
    let mut withdrawn = empty_dirs;
    withdrawn.peers[0].cert_hashes = [rotated.clone()].into();
    withdrawn.deadlines.clear();
    withdrawn.deadlines.insert(rotated, deadline);
    policy.replace(withdrawn);
    assert_eq!(closed(&lease3), std::task::Poll::Ready(Reason::Forbidden));

    // A rootless peer admitted on a .kixel request path stays subscribe-empty across in-place updates.
    let mut rootless = peer_admission(&leaf);
    rootless.root = None;
    rootless.subscribe = prefixes(&["sub"]);
    let rootless_policy = Policy::new(None, vec![rootless], BTreeSet::new(), true);
    let mut kixel_req = tls_request(&leaf, &[]);
    kixel_req.path = "/project/.kixel".into();
    let rootless_lease = rootless_policy.admit(&kixel_req).unwrap();
    assert!(rootless_lease.grant().subscribe.path.is_empty());
    let mut updated_rootless = rootless_policy.rules();
    updated_rootless.peers[0].subscribe = prefixes(&["sub2"]);
    updated_rootless.deadlines.insert(leaf, deadline);
    rootless_policy.replace(updated_rootless);
    assert!(closed(&rootless_lease).is_pending());
    assert!(rootless_lease.grant().subscribe.path.is_empty());
}

#[test]
fn client_jwt_metadata_and_hidden_publish_exclusions_follow_contract() {
    moq_tokio::crypto::install_default();
    let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let leaf = "aa".repeat(32);
    let policy = Policy::new(
        Some(key.verifying().unwrap()),
        vec![peer_admission(&leaf)],
        BTreeSet::new(),
        true,
    );

    let admit = |claims: &Claims, path: &str| {
        let mut req = moq_auth::Request::new("client", Transport::Quic, path);
        req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(claims).unwrap()));
        policy.admit(&req).unwrap().grant()
    };

    // jti populates metadata["jti"]; absent jti leaves metadata empty.
    let with_jti = Claims::default()
        .with_root("org")
        .with_id("caller-42".parse::<moq_auth::TokenId>().unwrap())
        .with_publish(prefixes(&["cam"]));
    let grant = admit(&with_jti, "/org");
    assert_eq!(
        grant.metadata.get("jti").map(String::as_str),
        Some("caller-42")
    );
    assert_eq!(grant.publish.exclude_hidden, prefixes(&[""]));

    let without_jti = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&["cam", "mic"]));
    let grant_wide = admit(&without_jti, "/org");
    assert!(grant_wide.metadata.is_empty());
    // Constant [""] so in-band refresh ["cam"] -> ["cam", "mic"] keeps identical exclude_hidden.
    assert_eq!(
        grant_wide.publish.exclude_hidden,
        grant.publish.exclude_hidden
    );

    // Wildcard and collapsed covering ["", ".kixel/node/edge"] both exclude hidden under "".
    for publish in [prefixes(&[""]), prefixes(&["", ".kixel/node/edge"])] {
        let claims = Claims::default().with_root("org").with_publish(publish);
        let g = admit(&claims, "/org");
        assert_eq!(g.publish.path, prefixes(&[""]));
        assert_eq!(g.publish.exclude_hidden, prefixes(&[""]));
    }

    // Non-covering mixed ["cam", ".kixel/node/edge"] excludes hidden only beneath "cam".
    let mixed = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&["cam", ".kixel/node/edge"]));
    let g = admit(&mixed, "/org");
    assert_eq!(g.publish.exclude_hidden, prefixes(&["cam"]));

    // Explicit hidden publish leaves exclude_hidden empty.
    let explicit = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&[".kixel/node/edge"]));
    let g = admit(&explicit, "/org");
    assert!(g.publish.exclude_hidden.is_empty());

    // Root-scoped org/.kixel/node/edge works both dialed at root (exclude_hidden [""])
    // and dialed at /org (rebased to explicit hidden prefix, exclude_hidden []).
    let rooted = Claims::default()
        .with_root("org/.kixel/node/edge")
        .with_publish(prefixes(&[""]));
    let at_leaf = admit(&rooted, "/org/.kixel/node/edge");
    assert_eq!(at_leaf.publish.path, prefixes(&[""]));
    assert_eq!(at_leaf.publish.exclude_hidden, prefixes(&[""]));
    let at_leaf_sub = admit(&rooted, "/org/.kixel/node/edge/sub");
    assert_eq!(at_leaf_sub.publish.path, prefixes(&[""]));
    assert_eq!(at_leaf_sub.publish.exclude_hidden, prefixes(&[""]));
    let at_org = admit(&rooted, "/org");
    assert_eq!(at_org.publish.path, prefixes(&[".kixel/node/edge"]));
    assert!(at_org.publish.exclude_hidden.is_empty());

    // Dialing a hidden connect path beneath a non-hidden publish prefix must not
    // bypass exclude_hidden, while explicit hidden prefixes stay allowed.
    let admit_raw = |claims: &Claims, path: &str| {
        let mut req = moq_auth::Request::new("client", Transport::Quic, path);
        req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(claims).unwrap()));
        policy.admit(&req)
    };
    let wildcard = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&[""]));
    for hidden_dial in [
        "/org/.kixel/node/edge",
        "/org/.kixel",
        "/org/.stats/node",
        "/org/a/.kixel/node/edge",
        r"/org/a\\/.kixel",
    ] {
        assert!(
            admit_raw(&wildcard, hidden_dial).is_err(),
            "wildcard publish token must be refused when dialing {hidden_dial}"
        );
    }
    // Escaped slash is inside a single non-hidden segment, not a hidden segment.
    assert_eq!(
        admit(&wildcard, r"/org/a\/.kixel").publish.path,
        prefixes(&[""])
    );

    let cam_only = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&["cam"]));
    assert!(admit_raw(&cam_only, "/org/cam/.secret").is_err());
    assert_eq!(
        admit(&cam_only, "/org/cam/sub").publish.path,
        prefixes(&[""])
    );

    assert!(admit_raw(&rooted, "/org/.kixel/node/edge/.secret").is_err());
    assert_eq!(
        admit(&explicit, "/org/.kixel/node/edge").publish.path,
        prefixes(&[""])
    );
    assert_eq!(
        admit(&explicit, "/org/.kixel").publish.path,
        prefixes(&["node/edge"])
    );
    assert_eq!(
        admit(&explicit, "/org/.kixel/node/edge/sub").publish.path,
        prefixes(&[""])
    );
    assert!(admit_raw(&explicit, "/org/.kixel/node/edge/.secret").is_err());

    // Wildcard publish + subscribe dialing /org/.stats/node keeps subscribe only, dropping publish.
    let wild_both = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&[""]))
        .with_subscribe(prefixes(&[""]));
    let stats_grant = admit(&wild_both, "/org/.stats/node");
    assert!(stats_grant.publish.path.is_empty());
    assert_eq!(stats_grant.subscribe.path, prefixes(&[""]));
    assert!(admit_raw(&wild_both, "/org/.kixel/node/edge").is_err());

    // mTLS peers never set publish.exclude_hidden so cluster forwarding of .kixel works.
    let peer_grant = policy.admit(&tls_request(&leaf, &[])).unwrap().grant();
    assert!(peer_grant.publish.exclude_hidden.is_empty());
    assert!(peer_grant.metadata.is_empty());
}

#[test]
fn structured_admission_refusal_reasons_map_to_session_errors() {
    use moq_auth::refusal::Reason as RefusalReason;
    use moq_net::SessionError;

    moq_tokio::crypto::install_default();
    let key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let other_key = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let unknown_kid_key =
        SigningKey::generate(Algorithm::EdDSA, Some("unknown-kid".parse().unwrap())).unwrap();
    let leaf = "bb".repeat(32);
    let revoked_leaf = "cc".repeat(32);
    let policy = Policy::new(
        Some(key.verifying().unwrap()),
        vec![peer_admission(&leaf)],
        [revoked_leaf.clone()].into_iter().collect(),
        true,
    );

    let expect = |err: Error, expected_reason: RefusalReason, expected_session: SessionError| {
        assert_eq!(SessionError::from(&err), expected_session);
        match err {
            Error::Refused(refusal) => assert_eq!(refusal.reason, expected_reason),
            other => panic!("expected Error::Refused, got {other:?}"),
        }
    };

    // Expired JWT -> Reason::Expired -> SessionError::Expired.
    let expired = Claims::default()
        .with_root("org")
        .with_publish(prefixes(&[""]))
        .with_expires(Wall::UNIX_EPOCH);
    let mut req = moq_auth::Request::new("client", Transport::Quic, "/org");
    req.token = Some(Token::new(Token::OUT_OF_BAND, key.sign(&expired).unwrap()));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Expired,
        SessionError::Expired,
    );

    // Malformed JWT, non-UTF-8, wrong kind, duplicate query, mismatched setup/query -> Reason::Malformed.
    req.token = Some(Token::new(Token::OUT_OF_BAND, b"not-a-jwt"));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Malformed,
        SessionError::MalformedAuthToken,
    );
    req.token = Some(Token::new(Token::OUT_OF_BAND, vec![0xff]));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Malformed,
        SessionError::MalformedAuthToken,
    );
    req.token = Some(Token::new(9, b"whatever"));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Malformed,
        SessionError::MalformedAuthToken,
    );
    let valid_jwt = key
        .sign(
            &Claims::default()
                .with_root("org")
                .with_publish(prefixes(&[""])),
        )
        .unwrap();
    req.token = None;
    req.query = Some(format!("jwt={valid_jwt}&jwt={valid_jwt}"));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Malformed,
        SessionError::MalformedAuthToken,
    );
    req.token = Some(Token::new(Token::OUT_OF_BAND, valid_jwt.clone()));
    req.query = Some("jwt=other".into());
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Malformed,
        SessionError::MalformedAuthToken,
    );

    // Wrong signature, wrong path, no keys, revoked peer, unknown peer -> Reason::Forbidden -> Unauthorized.
    req.query = None;
    req.token = Some(Token::new(
        Token::OUT_OF_BAND,
        other_key
            .sign(
                &Claims::default()
                    .with_root("org")
                    .with_publish(prefixes(&[""])),
            )
            .unwrap(),
    ));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );

    req.token = Some(Token::new(
        Token::OUT_OF_BAND,
        unknown_kid_key
            .sign(
                &Claims::default()
                    .with_root("org")
                    .with_publish(prefixes(&[""])),
            )
            .unwrap(),
    ));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );

    // Crafted unverified JWT header with embedded newline in kid maps to Forbidden cleanly.
    // Header decodes to {"alg":"EdDSA","kid":"x\nfake"}.
    req.token = Some(Token::new(
        Token::OUT_OF_BAND,
        b"eyJhbGciOiJFZERTQSIsImtpZCI6InhcbmZha2UifQ.e30.c2ln",
    ));
    expect(
        policy.admit(&req).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );

    let mut wrong_path = moq_auth::Request::new("client", Transport::Quic, "/other");
    wrong_path.token = Some(Token::new(Token::OUT_OF_BAND, valid_jwt.clone()));
    expect(
        policy.admit(&wrong_path).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );

    let keyless = Policy::new(None, vec![], BTreeSet::new(), true);
    expect(
        keyless.admit(&wrong_path).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );

    expect(
        policy.admit(&tls_request(&revoked_leaf, &[])).unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );
    expect(
        policy
            .admit(&tls_request(&"dd".repeat(32), &[]))
            .unwrap_err(),
        RefusalReason::Forbidden,
        SessionError::Unauthorized,
    );
}

#[test]
fn compiled_rules_normalize_both_pins_and_revocations() {
    let leaf = "ab".repeat(32);
    let issuer = "cd".repeat(32);
    let formatted = |byte: &str| format!("SHA256:{}", format!("{byte}:").repeat(32));
    let request = tls_request(&leaf, &[&leaf, &issuer]);
    let policy = Policy::new(
        None,
        vec![peer_admission(&leaf)],
        [formatted("CD")].into(),
        true,
    );
    assert!(
        policy.admit(&request).is_err(),
        "noncanonical issuer revocation was ignored"
    );

    let pinned = Policy::new(
        None,
        vec![peer_admission(&formatted("AB"))],
        BTreeSet::new(),
        true,
    );
    let lease = pinned.admit(&request).unwrap();
    let mut rules = pinned.rules();
    rules.deadlines.insert(formatted("AB"), wall(100));
    rules.revoked.insert(formatted("AB"));
    pinned.replace(rules);
    assert_eq!(closed(&lease), std::task::Poll::Ready(Reason::Forbidden));
}

#[test]
fn malformed_rule_entries_abort_compilation_and_release_filters_exact_ids() {
    let leaf = "ab".repeat(32);
    let pin = leaf.as_bytes().to_vec();
    let malformed = b"ab:cd::".to_vec();
    let peer = engine::Configured {
        id: "edge".into(),
        root: None,
        certificates: vec![(pin.clone(), Some(10)), (pin.clone(), Some(7))],
        publish: vec!["cam".into()],
        subscribe: vec![],
        directions: engine::Directions {
            dial: vec![],
            accept: vec![],
            push: vec![],
            listen: vec![],
        },
    };
    let mut invalid = peer.clone();
    invalid.certificates.push((malformed.clone(), None));
    assert_eq!(
        engine::new_rules(vec![peer.clone(), invalid], vec![], true, None).unwrap_err(),
        engine::HashError::Separators
    );
    assert_eq!(
        engine::new_rules(vec![peer.clone()], vec![pin, malformed], true, None).unwrap_err(),
        engine::HashError::Separators
    );

    let rules =
        || engine::new_rules(vec![peer.clone()], vec![], true, Some("edge".into())).unwrap();
    let mut state = engine::new_engine(rules());
    let admit = |state: &mut engine::PolicyEngine, hash: &str| {
        let cert = engine::certificate(hash.as_bytes(), vec![], Some(5)).unwrap();
        engine::admit_peer(state, cert, false, false, vec![], "")
    };
    assert_eq!(
        admit(&mut state, &"cd".repeat(32)),
        Err(Refusal::UnknownPeer)
    );
    for id in 0..4 {
        let (actual, grant) = admit(&mut state, &leaf).unwrap();
        assert_eq!(actual, id);
        assert_eq!(grant.expires, Some(10));
        assert_eq!(grant.tier.as_deref(), Some("edge"));
    }
    engine::release(&mut state, vec![3, 1, 1, 99]);
    let (id, grant) = admit(&mut state, &leaf).unwrap();
    assert_eq!(id, 4);
    assert_eq!(
        engine::replace_rules(&mut state, rules(), 0),
        [0, 2, 4].map(|id| (id, Action::Update(grant.clone())))
    );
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
