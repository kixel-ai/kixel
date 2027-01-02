use super::*;
use crate::test::{parse, prefixes};
use base64::Engine;
use proptest::prelude::*;
use std::ffi::OsString;

#[test]
fn public_listener_never_reuses_mesh_identity() {
    let cli = Cli {
        listen: Some("127.0.0.1:0".into()),
        listen_cert: Some("public.pem".into()),
        listen_key: Some("public.key".into()),
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["mesh-ca.pem".into()],
        peer_cert: Some("mesh.pem".into()),
        peer_key: Some("mesh.key".into()),
        ..Default::default()
    };
    let config = cli
        .clone()
        .resolve()
        .expect("separate public and mesh identities");
    assert_eq!(
        config.relay.listen.config.tls.cert,
        [PathBuf::from("public.pem")]
    );
    assert_eq!(
        config.relay.listen.config.tls.key,
        [PathBuf::from("public.key")]
    );
    assert_eq!(
        config.relay.cluster.listen.cert,
        [PathBuf::from("mesh.pem")]
    );
    assert_eq!(config.relay.cluster.listen.key, [PathBuf::from("mesh.key")]);
    assert_eq!(
        config.relay.connect.tls.cert,
        Some(PathBuf::from("mesh.pem"))
    );
    assert_eq!(
        config.relay.connect.tls.key,
        Some(PathBuf::from("mesh.key"))
    );

    let mut missing_public = cli;
    missing_public.listen_cert = None;
    missing_public.listen_key = None;
    assert!(
        missing_public.resolve().is_err(),
        "mesh identity does not silently become the public certificate"
    );
}
#[test]
fn peer_defaults_are_scoped() {
    let peer = Endpoint::from_url("moqt://127.0.0.1:443".into());
    assert!(peer.push.values().is_empty());
    assert!(peer.listen.values().is_empty());
    assert!(peer.dial.values().is_empty());
    assert!(peer.accept.values().is_empty());
    assert!(
        prefixes_or_all(&PrefixInput::Many(Vec::new()))
            .unwrap()
            .is_empty()
    );
}
#[test]
fn kixel_push_limits_come_from_toml() {
    let body = "[kixel.client]\npushes=3\npush_groups=4\npush_buffer='2KiB'\n\
                [kixel.peer]\npushes=5\npush_groups=6\npush_buffer='3KiB'";
    let kixel = configured(body, &[]).unwrap().relay.kixel;
    assert_eq!(kixel.enabled, Some(true));
    assert_eq!(kixel.client.pushes, 3);
    assert_eq!(kixel.client.push_groups, 4);
    assert_eq!(kixel.client.push_buffer.resolve().unwrap(), Some(2 << 10));
    assert_eq!(kixel.peer.pushes, 5);
    assert_eq!(kixel.peer.push_groups, 6);
    assert_eq!(kixel.peer.push_buffer.resolve().unwrap(), Some(3 << 10));
}

#[test]
fn push_limits_are_not_flags() {
    for role in ["client", "peer"] {
        for limit in ["pushes", "push-groups", "push-buffer"] {
            let flag = format!("--kixel-{role}-{limit}");
            for args in [vec![flag.clone(), "3".into()], vec![format!("{flag}=3")]] {
                let error = Cli::parse(args.into_iter().map(OsString::from)).unwrap_err();
                assert_eq!(error, format!("unrecognized argument: {flag}"));
            }
        }
    }
}

#[test]
fn push_routing_enables_kixel_and_keeps_directional_peer_scopes() {
    let mut peer = Endpoint::from_url("moqt://peer.example/".into());
    peer.push = PrefixInput::One("ingest".into());
    peer.listen = PrefixInput::One("collect".into());
    let config = Cli {
        peers: vec![peer],
        listen_cert: Some(PathBuf::from("listen.pem")),
        listen_key: Some(PathBuf::from("listen.key")),
        mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
        peer_cert: Some(PathBuf::from("peer.pem")),
        peer_key: Some(PathBuf::from("peer.key")),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(config.relay.kixel.enabled, Some(true));
    let peer = &config.relay.cluster.connect[0];
    assert_eq!(peer.push(), Some(&prefixes(&["ingest"])));
    assert_eq!(peer.listen(), Some(&prefixes(&["collect"])));

    let disabled = Cli {
        kixel: Some(false),
        peers: vec![Endpoint {
            push: PrefixInput::One("ingest".into()),
            ..Endpoint::from_url("moqt://peer.example/".into())
        }],
        listen_cert: Some(PathBuf::from("listen.pem")),
        listen_key: Some(PathBuf::from("listen.key")),
        mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
        peer_cert: Some(PathBuf::from("peer.pem")),
        peer_key: Some(PathBuf::from("peer.key")),
        ..Default::default()
    };
    assert!(disabled.resolve().is_err());
}
#[test]
fn resolve_sets_upstream_and_peer_scopes_without_transit_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("node");
    let payload = serde_json::to_string(&moq_auth::Claims::default()).unwrap();
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).unwrap();
    let mut upstream = Endpoint::from_url("https://upstream.example/".into());
    upstream.publish = PrefixInput::One("tenant-a".into());
    upstream.subscribe = PrefixInput::One("tenant-a".into());
    upstream.token_file = Some(token_path.clone());
    let mut peer = Endpoint::from_url("moqt://peer.example/".into());
    peer.publish = PrefixInput::One("tenant-a".into());
    peer.subscribe = PrefixInput::Many(vec!["tenant-a".into(), "a/.kixel/node/edge".into()]);
    let mut reserved = Endpoint::from_url("moqt://reserved.example/".into());
    reserved.root = Some("project/.kixel".into());
    let config = Cli {
        kixel: Some(true),
        upstreams: vec![upstream],
        peers: vec![peer, reserved],
        listen_cert: Some(PathBuf::from("listen.pem")),
        listen_key: Some(PathBuf::from("listen.key")),
        mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
        peer_cert: Some(PathBuf::from("peer.pem")),
        peer_key: Some(PathBuf::from("peer.key")),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(config.relay.cluster.connect.len(), 3);
    let upstream = &config.relay.cluster.connect[0];
    assert!(upstream.upstream());
    assert_eq!(upstream.priority(), Some(-1));
    assert_eq!(upstream.cost(), Some(UPSTREAM_COST));
    assert_eq!(upstream.dial(), Some(&moq_net::Prefixes::new()));
    assert_eq!(upstream.accept(), Some(&moq_net::Prefixes::new()));
    assert_eq!(upstream.import(), Some(&prefixes(&["tenant-a"])));
    assert_eq!(upstream.export(), Some(&prefixes(&["tenant-a"])));
    let peer = &config.relay.cluster.connect[1];
    assert_eq!(peer.export(), Some(&prefixes(&["tenant-a"])));
    assert_eq!(
        config.relay.cluster.connect[2].export(),
        Some(&moq_net::Prefixes::new())
    );
    assert!(!peer.upstream());
    assert_eq!(peer.priority(), None);
    assert_eq!(peer.cost(), Some(LOCAL_COST));
    assert_eq!(peer.dial(), Some(&moq_net::Prefixes::new()));
    assert_eq!(peer.accept(), Some(&moq_net::Prefixes::new()));
}

#[test]
fn upstream_priority_and_standby_defaults_preserve_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("node.jwt");
    let payload = serde_json::to_string(&moq_auth::Claims::default()).unwrap();
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).unwrap();

    let default_body = format!(
        r#"
token_file = {:?}
[[upstream]]
url = "https://primary.example/"
[[upstream]]
url = "https://secondary.example/"
cost = 15
[[peer]]
url = "moqt://local.example/"
"#,
        token_path.display()
    );
    let node = configured(&default_body, &[]).unwrap();
    assert_eq!(node.relay.cluster.standby, Some(true));
    assert_eq!(node.relay.cluster.connect.len(), 3);
    assert_eq!(node.relay.cluster.connect[0].priority(), Some(-1));
    assert_eq!(node.relay.cluster.connect[0].cost(), Some(UPSTREAM_COST));
    assert_eq!(node.relay.cluster.connect[1].priority(), Some(-1));
    assert_eq!(node.relay.cluster.connect[1].cost(), Some(15));
    assert_eq!(node.relay.cluster.connect[2].priority(), None);
    assert_eq!(node.relay.cluster.connect[2].cost(), Some(LOCAL_COST));

    let opt_out = configured("[cluster]\nstandby = false\n", &[]).unwrap();
    assert_eq!(opt_out.relay.cluster.standby, Some(false));

    let opt_in = configured("[cluster]\nstandby = true\n", &[]).unwrap();
    assert_eq!(opt_in.relay.cluster.standby, Some(true));
}
#[test]
fn inbound_only_peer_from_toml_is_admission_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node");
    let hash = "ab".repeat(32);
    std::fs::write(
        &path,
        format!(
            "cluster_listen = \"127.0.0.1:0\"\n[listen.tls]\ncert = [\"public.pem\"]\nkey = [\"public.key\"]\n\n[[peer]]\nid = \"edge\"\ncert_hashes = [\"{hash}\"]\n"
        ),
    )
    .unwrap();
    let node = Cli {
        config: Some(path.clone()),
        mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
        peer_cert: Some(PathBuf::from("mesh.pem")),
        peer_key: Some(PathBuf::from("mesh.key")),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    let lease = node
        .policy
        .admit(&crate::test::tls_request(&hash, &[]))
        .unwrap();
    assert!(lease.poll_closed(&kio::Waiter::noop()).is_pending());
    let mut rules = node.policy.rules();
    rules.peers.retain(|peer| peer.id != "edge");
    node.policy.replace(rules);
    assert_eq!(
        lease.poll_closed(&kio::Waiter::noop()),
        std::task::Poll::Ready(moq_auth::lease::Reason::Forbidden)
    );
    assert!(node.relay.cluster.connect.is_empty());
}

#[test]
fn load_file_rejects_unsupported_relay_sections() {
    for body in [
        "[listen.tls]\nroot = [\"ca.pem\"]\n",
        "[web]",
        "[internal]",
        "[web.http]",
        "[web]\nroot = [\"ca.pem\"]\n",
        "[web.https]\nroot = [\"ca.pem\"]\n",
        "[auth]\nurl = \"https://auth.example\"\n",
        "[cluster]\nconnect = [\"https://peer.example\"]\n",
        "[cluster]\ntoken = \"cluster.jwt\"\n",
        "[cluster.api]\nurl = \"https://peers.example\"\n",
        "[cluster.lan]\nenabled = true\n",
        "peer_certs = \"mesh.pem\"\n",
        "[kixel]\nenabled = \"yes\"\n",
        "[kixel.client]\npush = 3\n",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        std::fs::write(&path, body).unwrap();
        let result = load_file(&path);
        assert!(result.is_err(), "accepted forbidden TOML: {body}");
    }
}

#[test]
fn load_file_covers_wrapper_and_relay_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node");
    std::fs::write(
            &path,
            r#"
auth_key = "auth.jwk"
mesh_ca = ["mesh-ca.pem"]
peer_cert = "mesh.pem"
peer_key = "mesh.key"
token_file = "upstream.jwt"
kixel = true
upstream = ["https://upstream.example/tenant-a"]
revoked_certs = ["aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa"]
cluster_listen = "127.0.0.1:4443"
allow_non_loopback = true

[[peer]]
id = "edge"
cert_hashes = ["bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb"]

[[expose]]
path = "cam"
target = "127.0.0.1:9000"

[[dial]]
path = "cam"
bind = "127.0.0.1:9001"

[listen]
bind = "127.0.0.1:4433"
[listen.tls]
cert = ["public.pem"]
key = ["public.key"]

[cluster]
node = "moql://node.example/"

"#,
        )
        .unwrap();
    let (relay, settings) = load_file(&path).unwrap();
    assert_eq!(settings.auth_key, Some(PathBuf::from("auth.jwk")));
    assert_eq!(settings.mesh_ca, [PathBuf::from("mesh-ca.pem")]);
    assert_eq!(settings.peer_cert, Some(PathBuf::from("mesh.pem")));
    assert_eq!(settings.peer_key, Some(PathBuf::from("mesh.key")));
    assert_eq!(settings.token_file, Some(PathBuf::from("upstream.jwt")));
    assert_eq!(
        settings.kixel.as_ref().and_then(KixelSetting::enabled),
        Some(true)
    );
    assert_eq!(settings.upstream.len(), 1);
    assert_eq!(settings.peer.len(), 1);
    assert_eq!(settings.revoked_certs.len(), 1);
    assert_eq!(settings.cluster_listen.as_deref(), Some("127.0.0.1:4443"));
    assert!(settings.allow_non_loopback);
    assert_eq!(settings.expose[0].path, "cam");
    assert_eq!(settings.dial[0].bind, "127.0.0.1:9001");
    assert_eq!(
        relay.listen.config.bind.unwrap().to_string(),
        "127.0.0.1:4433"
    );
    assert_eq!(relay.listen.config.tls.cert, [PathBuf::from("public.pem")]);
    assert_eq!(relay.cluster.node.as_deref(), Some("moql://node.example/"));
}

#[test]
fn toml_refuses_two_values_for_one_mesh_setting() {
    let load = |body: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        std::fs::write(&path, body).unwrap();
        load_file(&path).map(|_| ())
    };
    for (wrapper, table, key) in [
        ("peer_cert = 'a'", "connect.tls", "cert"),
        ("peer_cert = 'a'", "cluster.listen", "cert"),
        ("peer_key = 'a'", "connect.tls", "key"),
        ("peer_key = 'a'", "cluster.listen", "key"),
        ("mesh_ca = ['a']", "connect.tls", "root"),
        ("mesh_ca = ['a']", "cluster.listen", "root"),
        ("cluster_listen = '127.0.0.1:1'", "cluster.listen", "bind"),
    ] {
        let relay = format!("[{table}]\n{key} = '127.0.0.1:2'");
        load(wrapper).unwrap();
        load(&relay).unwrap();
        let name = wrapper.split(' ').next().unwrap();
        assert_eq!(
            load(&format!("{wrapper}\n{relay}"))
                .unwrap_err()
                .to_string(),
            format!("{name} conflicts with [{table}] {key}; set only one")
        );
    }
    // One CA can back separate client and server certificates.
    load("mesh_ca=['a']\n[connect.tls]\ncert='b'\nkey='c'\n[cluster.listen]\ncert='d'\nkey='e'")
        .unwrap();
    // Flags still take precedence over the file.
    let tls = configured("[connect.tls]\ncert='file.pem'", &[]).unwrap();
    assert_eq!(tls.relay.connect.tls.cert, Some(PathBuf::from("peer.pem")));
}

#[test]
fn load_file_accepts_kixel_bool_and_table_forms() {
    for (index, (body, enabled)) in [
        ("bool-true", ("kixel = true", true)),
        (
            "table-true",
            ("[kixel]\nenabled = true\n[kixel.client]\ntunnels = 7", true),
        ),
        ("table-false", ("[kixel]\nenabled = false", false)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        std::fs::write(&path, body).unwrap();
        let (relay, settings) = load_file(&path).unwrap();
        assert_eq!(
            settings.kixel.as_ref().and_then(KixelSetting::enabled),
            Some(enabled)
        );
        if index == "table-true" {
            assert_eq!(relay.kixel.client.tunnels, 7);
        }
    }
}

fn configured(body: &str, flags: &[&str]) -> Result<NodeConfig> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("node.toml");
    std::fs::write(&path, body)?;
    let args = [
        "--listen-cert=public.pem",
        "--listen-key=public.key",
        "--mesh-ca=ca.pem",
        "--peer-cert=peer.pem",
        "--peer-key=peer.key",
        "--config",
    ]
    .map(OsString::from)
    .into_iter()
    .chain([path.into_os_string()])
    .chain(flags.iter().map(OsString::from));
    parse(args).resolve()
}

#[test]
fn peer_identity_and_roots_are_unambiguous() {
    let hash = "ac".repeat(32);
    let first = format!(
        "[connect.tls]\nsystem_roots=false\n[[peer]]\nid='a'\nurl='moql://one'\nroot=''\nsubscribe='public'\ncert_hashes=['{hash}']\n"
    );
    let node = configured(&first, &[]).unwrap();
    assert_eq!(node.relay.connect.tls.system_roots, Some(false));
    assert_eq!(node.relay.cluster.connect[0].root(), None);
    let request = crate::test::tls_request(&hash, &[]);
    let grant = node.policy.admit(&request).unwrap().grant();
    let granted = moq_relay::auth::Granted::new(&request.path, &grant).unwrap();
    assert_eq!(request.path, "/tenant-a");
    assert!(granted.root.is_empty());
    assert_eq!(granted.subscribe.path, prefixes(&["public"]));

    let implicit = configured(&first.replace("root=''", ""), &[]).unwrap();
    let grant = implicit.policy.admit(&request).unwrap().grant();
    let granted = moq_relay::auth::Granted::new(&request.path, &grant).unwrap();
    assert_eq!(granted.root.as_str(), "tenant-a");
    for (second, error) in [
        ("id='a'".to_owned(), "duplicate peer id"),
        (
            format!("cert_hashes=['SHA256:{}']", hash.to_uppercase()),
            "duplicate peer certificate hash",
        ),
    ] {
        let body = format!("{first}[[peer]]\nurl='moql://two'\n{second}");
        assert!(
            configured(&body, &[])
                .err()
                .unwrap()
                .to_string()
                .contains(error)
        );
    }
}

#[test]
fn proxy_uniqueness_spans_toml_and_flags_and_respects_transport() {
    let file = "[[expose]]\npath='dns'\ntarget='localhost:53'\nprotocol='tcp'\n[[dial]]\npath='dns'\nbind='[::1]:53'";
    for flag in [
        "--dial=tcp://[0:0:0:0:0:0:0:1]:53=second",
        "--expose=dns=tcp://other:53",
    ] {
        assert!(
            configured(file, &[flag])
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate")
        );
    }
    let node = configured(
        file,
        &[
            "--dial=udp://[::1]:53=dns",
            "--expose=dns=udp://localhost:53",
            "--dial=[::1]:0=a",
            "--dial=[::1]:0=b",
        ],
    )
    .unwrap();
    assert_eq!(node.proxy.dial.len(), 4);
    assert_eq!(node.proxy.expose[0].protocol, ProxyProtocol::Tcp);
    assert_eq!(node.proxy.expose[1].protocol, ProxyProtocol::Udp);
    assert_eq!(node.proxy.expose[1].target, "localhost:53");
    assert_eq!(node.relay.kixel.enabled, Some(true));
}

#[test]
fn proxy_config_rejects_invalid_endpoints_before_startup() {
    for target in [
        "http://host:80",
        "udp://",
        "tcp://tcp://host:22",
        "host",
        "host:65536",
        ":22",
        "://host:22",
    ] {
        assert!(
            configured("", &[&format!("--expose=x={target}")]).is_err(),
            "{target}"
        );
    }
    for flag in [
        "--dial=http://127.0.0.1:80=x",
        "--dial=tcp://=x",
        "--dial=udp://localhost:53=x",
    ] {
        assert!(configured("", &[flag]).is_err(), "{flag}");
    }
    let conflict = "[[expose]]\npath='x'\ntarget='udp://host:22'\nprotocol='tcp'";
    assert!(
        configured(conflict, &[])
            .err()
            .unwrap()
            .to_string()
            .contains("conflicts")
    );
    let public = "[[dial]]\npath='x'\nbind='0.0.0.0:22'\nprotocol='udp'";
    assert!(
        configured(public, &[])
            .err()
            .unwrap()
            .to_string()
            .contains("not loopback")
    );
    let allowed = format!("allow_non_loopback=true\n{public}");
    assert!(configured(&allowed, &[]).is_ok());
    assert!(configured(&allowed, &["--allow-non-loopback=false"]).is_err());
}

#[test]
fn toml_limits_enable_kixel_and_conflict_with_disabled_mode() {
    for role in ["client", "peer"] {
        for limit in [
            "tunnels=7",
            "flows=9",
            "buffer='1KiB'",
            "pushes=3",
            "push_groups=4",
            "push_buffer='5KiB'",
        ] {
            let file = format!("[kixel.{role}]\n{limit}");
            assert_eq!(
                configured(&file, &[]).unwrap().relay.kixel.enabled,
                Some(true)
            );
            let disabled = format!("[kixel]\nenabled=false\n{file}");
            assert!(
                configured(&disabled, &[])
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("kixel.enabled=true")
            );
        }
    }
}

proptest! {
    #[test]
    fn hash_forms_normalize_to_the_same_bytes(bytes in any::<[u8; 32]>(), offset in 0..64usize) {
        let digest: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let colon = bytes.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(":");
        for input in [&digest, &colon, &format!(" SHA256:{colon} "), &format!("\u{2002}sHa256:{colon}:\n")] {
            prop_assert_eq!(normalize_hash(input).unwrap(), digest.as_str());
        }
        for invalid in [format!("{digest}:"), format!("{colon}::"), colon.replacen(':', "", 1)] {
            prop_assert_eq!(
                normalize_hash(&invalid).unwrap_err().to_string(),
                "certificate hash separators must delimit hexadecimal bytes"
            );
        }
        let mut invalid = digest.clone();
        invalid.replace_range(offset..=offset, "z");
        prop_assert!(normalize_hash(&invalid).is_err());
        prop_assert!(normalize_hash(&digest[..offset]).is_err());
        invalid = digest;
        invalid.insert(offset, ':');
        prop_assert!(normalize_hash(&invalid).is_err());
    }

    #[test]
    fn endpoint_protocols_must_agree(addr in any::<SocketAddr>(), udp in any::<bool>(), unknown in "[a-z]{4,10}") {
        let (protocol, name, other) = if udp { (ProxyProtocol::Udp,"udp","tcp") } else { (ProxyProtocol::Tcp,"tcp","udp") };
        let text = addr.to_string();
        let endpoint = format!("{name}://{addr}");
        for (input, field) in [(&text, Some(name)), (&endpoint, None), (&endpoint, Some(name))] {
            prop_assert_eq!(proxy_endpoint(input, field).unwrap(), (protocol, text.as_str()));
        }
        prop_assert!(proxy_endpoint(&endpoint, Some(other)).is_err());
        prop_assert!(proxy_endpoint(&text, Some(&unknown)).is_err());
        let malformed = format!("{unknown}://{text}");
        prop_assert!(proxy_endpoint(&malformed, None).is_err());
    }

    #[test]
    fn non_loopback_dials_require_opt_in(addr in any::<SocketAddr>(), scheme in prop::sample::select(vec!["", "tcp://", "udp://"])) {
        let arg = format!("--dial={scheme}{addr}=test");
        let args = ["--listen-cert=cert", "--listen-key=key", &arg].map(OsString::from);
        let result = parse(args.clone()).resolve();
        prop_assert_eq!(result.is_ok(), addr.ip().is_loopback());
        let allowed = parse(args.into_iter().chain(["--allow-non-loopback".into()])).resolve().unwrap();
        prop_assert_eq!(allowed.proxy.dial[0].bind.to_string(), addr.to_string());
    }

    #[test]
    fn disabled_kixel_never_ignores_a_route_or_limit(
        scope in prop::sample::select(vec!["dial", "accept", "push", "listen"]),
        kind in prop::sample::select(vec!["peer", "upstream"]),
        role in prop::sample::select(vec!["client", "peer"]),
        limit in prop::sample::select(vec!["pushes=1", "push_groups=2", "push_buffer='1KiB'"]),
        path in "[a-z]{1,16}", scheme in prop::sample::select(vec!["tcp", "udp"]),
    ) {
        let body = format!("kixel=false\n[[{kind}]]\nurl='moql://host'\n{scope}='{path}'");
        let error = configured(&body, &[]).err().unwrap();
        prop_assert!(error.to_string().contains("kixel.enabled=true"));
        let limits = format!("[kixel.{role}]\n{limit}");
        for (body, flag) in [(limits.as_str(), None), ("", Some(format!("--expose={path}={scheme}://host:123"))),
                             ("", Some(format!("--dial={scheme}://127.0.0.1:0={path}")))] {
            let flags: Vec<_> = ["--kixel=false"].into_iter().chain(flag.as_deref()).collect();
            let error = configured(body, &flags).err().unwrap();
            prop_assert!(error.to_string().contains("kixel.enabled=true"));
        }
    }
}

#[test]
fn revoked_pins_never_turn_into_an_unpinned_connection() {
    let a = "ab".repeat(32);
    let b = "cd".repeat(32);
    let mut cli = parse(
        [
            "--listen-cert=cert",
            "--listen-key=key",
            "--mesh-ca=ca",
            "--peer-cert=mesh",
            "--peer-key=key",
            &format!("--peer=moqt://relay,cert={a},cert={b}"),
            &format!("--revoked-cert=SHA256:{}", a.to_uppercase()),
        ]
        .map(OsString::from),
    );
    let partial = cli.clone().resolve().unwrap();
    let [peer] = partial.relay.cluster.connect.as_slice() else {
        panic!("expected one link")
    };
    assert_eq!(peer.fingerprints(), Some(std::slice::from_ref(&b)));
    cli.revoked_certs.insert(b);
    assert!(cli.resolve().unwrap().relay.cluster.connect.is_empty());
}

#[test]
fn every_form_encoding_of_jwt_is_refused_only_as_a_name() {
    for j in ["j", "%6a", "%6A"] {
        for w in ["w", "%77"] {
            for t in ["t", "%74"] {
                let name = format!("{j}{w}{t}");
                for query in [
                    name.clone(),
                    format!("&{name}&"),
                    format!("a=1&{name}=2"),
                    format!("a={name}&{name}%26&{name}=&"),
                ] {
                    let url = format!("moqt://relay.example/?{query}");
                    assert!(
                        ensure_secure_url(&url)
                            .unwrap_err()
                            .to_string()
                            .contains("peer URL cannot carry a JWT"),
                        "{url}"
                    );
                }
                let benign = format!("moqt://relay.example/?+{name}&{name}+&a={name}&{name}%3d");
                ensure_secure_url(&benign).unwrap();
            }
        }
    }
}

#[test]
fn claims_require_the_full_moq_schema_before_exposing_the_root() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    for json in [
        r#"{"root":"tenant","rot":"other"}"#,
        r#"{"root":null}"#,
        r#"{"root":"a","root":"b"}"#,
        r#"{"root":"a","put":"x","publish":["y"]}"#,
        r#"{"publish":["*"]}"#,
        r#"["tenant"]"#,
        "{",
    ] {
        let token = format!("a.{}", URL_SAFE_NO_PAD.encode(json));
        assert!(token_root(&token).is_err(), "{json}");
    }
    for json in [
        "{}",
        r#"{"iss":{"root":"hidden"}}"#,
        r#"{"ro\u006ft":"tenant","push":["x"]}"#,
    ] {
        let token = format!("a.{}", URL_SAFE_NO_PAD.encode(json));
        assert_eq!(
            token_root(&token).unwrap(),
            serde_json::from_str::<moq_auth::Claims>(json).unwrap().root
        );
    }
}

#[test]
fn credentials_follow_the_resolved_sources() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.toml");
    let cli_token = dir.path().join("cli.jwt");
    let endpoint_token = dir.path().join("endpoint.jwt");
    let file_token = dir.path().join("global.jwt");
    for (name, path) in [
        ("cli", &cli_token),
        ("endpoint", &endpoint_token),
        ("global", &file_token),
    ] {
        std::fs::write(path, format!("header.e30.{name}")).unwrap();
    }
    std::fs::write(
        &file,
        format!(
            r#"
token_file = '{}'
mesh_ca = ['file.ca']
peer_cert = 'file.pem'
peer_key = 'file.key'
[[upstream]]
url = 'https://relay/a'
token_file = '{}'
[[upstream]]
url = 'https://relay/b'
"#,
            file_token.display(),
            endpoint_token.display()
        ),
    )
    .unwrap();

    let mut cli = Cli {
        config: Some(file),
        listen_cert: Some("public.pem".into()),
        listen_key: Some("public.key".into()),
        peer_cert: Some("cli.pem".into()),
        mesh_ca: vec!["cli.ca".into()],
        token_file: Some(cli_token),
        ..Default::default()
    };
    let relay = cli.clone().resolve().unwrap().relay;
    assert_eq!(
        relay.cluster.connect[0].token(),
        Some("header.e30.endpoint")
    );
    assert_eq!(relay.cluster.connect[1].token(), Some("header.e30.cli"));
    assert_eq!(relay.connect.tls.root, [PathBuf::from("cli.ca")]);
    assert_eq!(relay.connect.tls.cert, Some("cli.pem".into()));
    assert_eq!(relay.connect.tls.key, Some("file.key".into()));
    cli.token_file = None;
    let relay = cli.resolve().unwrap().relay;
    assert_eq!(relay.cluster.connect[1].token(), Some("header.e30.global"));
}

#[test]
fn headless_mode_disables_public_listener_for_each_mesh_path() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("upstream.jwt");
    let payload = serde_json::to_string(&moq_auth::Claims::default()).unwrap();
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).unwrap();

    // 1. Cluster listener only.
    let cluster_only = Cli {
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["mesh-ca.pem".into()],
        peer_cert: Some("mesh.pem".into()),
        peer_key: Some("mesh.key".into()),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(cluster_only.relay.listen.config.enabled, Some(false));

    // 2. Outbound peer only (no cluster listener).
    let peer_only = Cli {
        peers: vec![Endpoint::from_url("moql://peer.example/".into())],
        mesh_ca: vec!["mesh-ca.pem".into()],
        peer_cert: Some("mesh.pem".into()),
        peer_key: Some("mesh.key".into()),
        expose: vec![ExposeMappingFile {
            protocol: None,
            path: "ssh".into(),
            target: "127.0.0.1:22".into(),
        }],
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(peer_only.relay.listen.config.enabled, Some(false));
    assert_eq!(peer_only.relay.kixel.enabled, Some(true));

    // 3. Upstream only (no cluster listener).
    let upstream_only = Cli {
        upstreams: vec![Endpoint::from_url("https://upstream.example/".into())],
        token_file: Some(token_path),
        dial: vec![DialMappingFile {
            protocol: None,
            path: "db".into(),
            bind: "127.0.0.1:5432".into(),
        }],
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(upstream_only.relay.listen.config.enabled, Some(false));
    assert_eq!(upstream_only.relay.kixel.enabled, Some(true));

    // 4. Control mode without public listener.
    let control_only = Cli {
        control: Some("https://control.example/v1/projects/p/sites/s/nodes/n".into()),
        cluster_listen: Some("10.0.0.8:4443".into()),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(control_only.relay.listen.config.enabled, Some(false));

    // 5. Explicit TOML `listen.enabled = false` preserves cluster timeout and reset secret.
    let toml_path = dir.path().join("headless.toml");
    std::fs::write(
        &toml_path,
        r#"
cluster_listen = "10.0.0.8:4443"
mesh_ca = ["mesh-ca.pem"]
peer_cert = "mesh.pem"
peer_key = "mesh.key"

[listen]
enabled = false
timeout = "15s"

[listen.reset]
secret = "reset.key"
"#,
    )
    .unwrap();
    let explicit = Cli {
        config: Some(toml_path),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert_eq!(explicit.relay.listen.config.enabled, Some(false));
    assert!(explicit.relay.listen.config.timeout.is_some());
    assert_eq!(
        explicit.relay.listen.config.reset.secret,
        Some(PathBuf::from("reset.key"))
    );

    // Default public listener stays enabled when public TLS or `[listen]` is configured.
    let public_default = Cli {
        listen_cert: Some("public.pem".into()),
        listen_key: Some("public.key".into()),
        ..Default::default()
    }
    .resolve()
    .unwrap();
    assert!(public_default.relay.listen.config.is_enabled());
}

#[test]
fn headless_refuses_idle_and_proxy_only_configs_without_mesh_path() {
    let dir = tempfile::tempdir().unwrap();
    let empty_toml = dir.path().join("empty.toml");
    std::fs::write(&empty_toml, "").unwrap();
    let disabled_toml = dir.path().join("disabled.toml");
    std::fs::write(&disabled_toml, "[listen]\nenabled = false\n").unwrap();
    let disabled_proxy_toml = dir.path().join("disabled-proxy.toml");
    std::fs::write(
        &disabled_proxy_toml,
        r#"
[listen]
enabled = false

[[expose]]
path = "ssh"
target = "127.0.0.1:22"

[[dial]]
path = "db"
bind = "127.0.0.1:5432"
"#,
    )
    .unwrap();

    let cases: [(&str, Cli); 12] = [
        ("empty CLI", Cli::default()),
        (
            "empty TOML",
            Cli {
                config: Some(empty_toml),
                ..Default::default()
            },
        ),
        (
            "explicit disabled TOML alone",
            Cli {
                config: Some(disabled_toml),
                ..Default::default()
            },
        ),
        (
            "--kixel alone",
            Cli {
                kixel: Some(true),
                ..Default::default()
            },
        ),
        (
            "mesh TLS without listener or peer",
            Cli {
                mesh_ca: vec!["mesh-ca.pem".into()],
                peer_cert: Some("mesh.pem".into()),
                peer_key: Some("mesh.key".into()),
                ..Default::default()
            },
        ),
        (
            "TCP --expose alone",
            parse(["--expose=ssh=127.0.0.1:22"].map(OsString::from)),
        ),
        (
            "UDP --expose alone",
            parse(["--expose=dns=udp://127.0.0.1:53"].map(OsString::from)),
        ),
        (
            "TCP --dial alone",
            parse(["--dial=127.0.0.1:2222=ssh"].map(OsString::from)),
        ),
        (
            "UDP --dial alone",
            parse(["--dial=udp://127.0.0.1:5353=dns"].map(OsString::from)),
        ),
        (
            "--expose and --dial together without mesh path",
            parse(["--expose=ssh=127.0.0.1:22", "--dial=127.0.0.1:2222=ssh"].map(OsString::from)),
        ),
        (
            "TOML disabled listener with expose and dial only",
            Cli {
                config: Some(disabled_proxy_toml),
                ..Default::default()
            },
        ),
        (
            "headless outbound peer with all pins revoked",
            parse(
                [
                    "--mesh-ca=ca.pem",
                    "--peer-cert=a.pem",
                    "--peer-key=a.key",
                    &format!("--peer=moql://hub.example/,cert={}", "ab".repeat(32)),
                    &format!("--revoked-cert={}", "ab".repeat(32)),
                    "--dial=127.0.0.1:5432=db",
                ]
                .map(OsString::from),
            ),
        ),
    ];

    for (label, cli) in cases {
        let err = cli
            .resolve()
            .err()
            .unwrap_or_else(|| panic!("accepted {label}"));
        assert!(
            err.to_string().contains("headless mode"),
            "{label}: unexpected error: {err}"
        );
    }
}

#[test]
fn headless_refuses_cert_key_auth_key_and_public_listener_settings() {
    moq_tokio::crypto::install_default();
    let dir = tempfile::tempdir().unwrap();
    // Use a real verifying key file so removing the disabled-listener guard
    // would actually succeed rather than fail on a missing file.
    let auth_key = dir.path().join("auth.jwk");
    moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None)
        .unwrap()
        .verifying()
        .unwrap()
        .to_file(&auth_key)
        .unwrap();
    let mesh_base = || Cli {
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["mesh-ca.pem".into()],
        peer_cert: Some("mesh.pem".into()),
        peer_key: Some("mesh.key".into()),
        ..Default::default()
    };

    // Implicit headless mode refuses `--auth-key` / `auth_key`.
    let mut with_auth_flag = mesh_base();
    with_auth_flag.auth_key = Some(auth_key.clone());
    let err = with_auth_flag.resolve().err().unwrap().to_string();
    assert!(
        err.contains("--auth-key") && err.contains("public listener is disabled"),
        "{err}"
    );

    let auth_toml = dir.path().join("headless-auth.toml");
    std::fs::write(
        &auth_toml,
        format!(
            "auth_key = {:?}\ncluster_listen = '127.0.0.1:0'\nmesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\n",
            auth_key.display()
        ),
    )
    .unwrap();
    let err = Cli {
        config: Some(auth_toml),
        ..Default::default()
    }
    .resolve()
    .err()
    .unwrap()
    .to_string();
    assert!(
        err.contains("--auth-key") && err.contains("public listener is disabled"),
        "{err}"
    );

    // Explicit `listen.enabled = false` refuses cert, key, auth-key, and public listener settings.
    let disabled_base = dir.path().join("disabled-base.toml");
    std::fs::write(
        &disabled_base,
        "cluster_listen = '127.0.0.1:0'\nmesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\n[listen]\nenabled = false\n",
    )
    .unwrap();

    let auth_key_for_cli = auth_key.clone();
    for (label, mutate, needle) in [
        (
            "--listen-cert",
            Box::new(|cli: &mut Cli| cli.listen_cert = Some("public.pem".into()))
                as Box<dyn Fn(&mut Cli)>,
            "public listener is disabled",
        ),
        (
            "--listen-key",
            Box::new(|cli: &mut Cli| cli.listen_key = Some("public.key".into())),
            "public listener is disabled",
        ),
        (
            "--listen-cert and --listen-key",
            Box::new(|cli: &mut Cli| {
                cli.listen_cert = Some("public.pem".into());
                cli.listen_key = Some("public.key".into());
            }),
            "public listener is disabled",
        ),
        (
            "--auth-key",
            Box::new(move |cli: &mut Cli| cli.auth_key = Some(auth_key_for_cli.clone())),
            "public listener is disabled",
        ),
        (
            "--listen",
            Box::new(|cli: &mut Cli| cli.listen = Some("127.0.0.1:0".into())),
            "public listener is disabled",
        ),
    ] {
        let mut cli = Cli {
            config: Some(disabled_base.clone()),
            ..Default::default()
        };
        mutate(&mut cli);
        let err = cli
            .resolve()
            .err()
            .unwrap_or_else(|| panic!("accepted {label} with disabled public listener"))
            .to_string();
        assert!(err.contains(needle), "{label}: unexpected error: {err}");
    }

    let auth_key_toml = format!(
        "auth_key = {:?}\n[listen]\nenabled = false\n",
        auth_key.display()
    );
    let toml_contradictions = [
        (
            "[listen.tls] cert/key",
            "[listen]\nenabled = false\n[listen.tls]\ncert = ['pub.pem']\nkey = ['pub.key']\n",
            "public listener is disabled",
        ),
        (
            "[listen.tls] generate",
            "[listen]\nenabled = false\n[listen.tls]\ngenerate = ['localhost']\n",
            "public listener is disabled",
        ),
        (
            "auth_key",
            auth_key_toml.as_str(),
            "public listener is disabled",
        ),
        (
            "[listen] bind",
            "[listen]\nenabled = false\nbind = '127.0.0.1:0'\n",
            "public listener is disabled",
        ),
        (
            "[listen.tcp] bind",
            "[listen]\nenabled = false\n[listen.tcp]\nbind = '127.0.0.1:4433'\n",
            "public listener is disabled",
        ),
        (
            "[listen.tcp] tls",
            "[listen]\nenabled = false\n[listen.tcp]\ntls = false\n",
            "public listener is disabled",
        ),
        #[cfg(unix)]
        (
            "[listen.unix] bind",
            "[listen]\nenabled = false\n[listen.unix]\nbind = '/tmp/kixel.sock'\n",
            "public listener is disabled",
        ),
        (
            "[listen] preferred_v4",
            "[listen]\nenabled = false\npreferred_v4 = '192.0.2.1:443'\n",
            "public listener is disabled",
        ),
        (
            "[listen.lb] id",
            "[listen]\nenabled = false\n[listen.lb]\nid = 'ab'\n",
            "public listener is disabled",
        ),
    ];
    for (index, (label, extra, needle)) in toml_contradictions.into_iter().enumerate() {
        let path = dir.path().join(format!("contradiction-{index}.toml"));
        std::fs::write(
            &path,
            format!(
                "cluster_listen = '127.0.0.1:0'\nmesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\n{extra}"
            ),
        )
        .unwrap();
        let err = Cli {
            config: Some(path),
            ..Default::default()
        }
        .resolve()
        .err()
        .unwrap_or_else(|| panic!("accepted {label} with disabled public listener"))
        .to_string();
        assert!(err.contains(needle), "{label}: unexpected error: {err}");
    }

    // `[listen]` timeout, version, and `[listen.reset] secret` without `--cluster-listen`
    // are refused when headless.
    for (index, (label, extra)) in [
        (
            "[listen.reset] secret",
            "[listen.reset]\nsecret = 'reset.key'\n",
        ),
        ("[listen] timeout", "timeout = '15s'\n"),
        ("[listen] version", "version = ['moq-lite-07']\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = dir
            .path()
            .join(format!("orphan-cluster-listen-{index}.toml"));
        std::fs::write(
            &path,
            format!(
                "mesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\npeer = ['moql://peer.example/']\n[listen]\nenabled = false\n{extra}"
            ),
        )
        .unwrap();
        let err = Cli {
            config: Some(path),
            ..Default::default()
        }
        .resolve()
        .err()
        .unwrap_or_else(|| panic!("accepted {label} without --cluster-listen"))
        .to_string();
        assert!(err.contains("--cluster-listen"), "{label}: {err}");
    }
}

#[test]
fn public_listener_refuses_incomplete_tls() {
    let dir = tempfile::tempdir().unwrap();
    let mesh_base = || Cli {
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["mesh-ca.pem".into()],
        peer_cert: Some("mesh.pem".into()),
        peer_key: Some("mesh.key".into()),
        ..Default::default()
    };

    let cli_cases: [(&str, Cli); 5] = [
        ("--listen without TLS", {
            let mut cli = mesh_base();
            cli.listen = Some("127.0.0.1:0".into());
            cli
        }),
        ("--listen with cert only", {
            let mut cli = mesh_base();
            cli.listen = Some("127.0.0.1:0".into());
            cli.listen_cert = Some("public.pem".into());
            cli
        }),
        ("--listen with key only", {
            let mut cli = mesh_base();
            cli.listen = Some("127.0.0.1:0".into());
            cli.listen_key = Some("public.key".into());
            cli
        }),
        ("--listen-cert alone", {
            let mut cli = mesh_base();
            cli.listen_cert = Some("public.pem".into());
            cli
        }),
        ("--listen-key alone", {
            let mut cli = mesh_base();
            cli.listen_key = Some("public.key".into());
            cli
        }),
    ];
    for (label, cli) in cli_cases {
        let err = cli
            .resolve()
            .err()
            .unwrap_or_else(|| panic!("accepted {label}"))
            .to_string();
        assert!(
            err.contains("public listener needs"),
            "{label}: unexpected error: {err}"
        );
    }

    let toml_cases = [
        (
            "explicit [listen] enabled = true",
            "[listen]\nenabled = true\n",
        ),
        ("empty [listen] table", "[listen]\n"),
        (
            "[listen.tcp] without TLS",
            "[listen.tcp]\nbind = '127.0.0.1:4433'\n",
        ),
        (
            "[listen.tcp] plaintext",
            "[listen.tcp]\nbind = '127.0.0.1:4433'\ntls = false\n",
        ),
        #[cfg(unix)]
        (
            "[listen.unix] without TLS",
            "[listen.unix]\nbind = '/tmp/kixel.sock'\n",
        ),
        (
            "partial [listen.tls] cert with generate",
            "[listen.tls]\ncert = ['public.pem']\ngenerate = ['localhost']\n",
        ),
    ];
    for (index, (label, extra)) in toml_cases.into_iter().enumerate() {
        let path = dir.path().join(format!("incomplete-tls-{index}.toml"));
        std::fs::write(
            &path,
            format!(
                "cluster_listen = '127.0.0.1:0'\nmesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\n{extra}"
            ),
        )
        .unwrap();
        let err = Cli {
            config: Some(path),
            ..Default::default()
        }
        .resolve()
        .err()
        .unwrap_or_else(|| panic!("accepted {label}"))
        .to_string();
        assert!(
            err.contains("public listener needs"),
            "{label}: unexpected error: {err}"
        );
    }
}
