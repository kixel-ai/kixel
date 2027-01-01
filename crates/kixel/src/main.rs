//! The `kixel` node, a small policy wrapper around `moq-relay`.

mod cli;
mod config;
mod control;
mod policy;
mod proxy;
mod udp;

use anyhow::{Context, Result};

pub(crate) const LOCAL_COST: u64 = 1;
pub(crate) const UPSTREAM_COST: u64 = 2;

pub(crate) use cli::Cli;
pub(crate) use config::NodeConfig;
#[cfg(test)]
pub(crate) use config::{
    CertificateHash, Endpoint, KixelSetting, PrefixInput, load_file, normalize_hash,
    prefixes_or_all, prefixes_or_empty,
};
pub(crate) use policy::admit_loop;
#[cfg(test)]
pub(crate) use policy::{PeerAdmission, Policy, has_jwt_query, query_jwts};
pub(crate) use proxy::spawn_proxies;
#[cfg(test)]
pub(crate) use proxy::{
    DialMapping, ExposeMapping, ExposeRuntime, PROXY_MAX_CONNECTIONS, bridge_tcp_tunnel, run_expose,
};

#[tokio::main]
async fn main() -> Result<()> {
    moq_tokio::crypto::install_default();
    let cli = Cli::parse(std::env::args_os().skip(1)).map_err(|error| anyhow::anyhow!(error))?;
    if let Some(url) = &cli.control {
        let control = control::Control::new(url, cli.control_token_file.as_deref())?;
        let config = cli.resolve()?;
        config.relay.log.init()?;
        return control.run(config).await;
    }
    let NodeConfig {
        relay,
        policy,
        proxy,
    } = cli.resolve()?;
    relay.log.init()?;
    let relay = moq_relay::Relay::load(relay).await?;
    let proxies = spawn_proxies(&proxy, &relay).await?;
    run_node(relay, policy, proxies).await
}

async fn run_node(
    mut relay: moq_relay::Relay,
    policy: policy::Policy,
    proxies: proxy::Proxies,
) -> Result<()> {
    let mut tasks = proxies.tasks;
    let admissions = relay
        .admissions()
        .context("kixel relay did not expose embedded admissions")?;
    tasks.spawn(async move {
        admit_loop(admissions, policy).await;
        Ok(())
    });
    run_tasks(relay, tasks).await
}

async fn run_tasks(
    relay: moq_relay::Relay,
    mut tasks: tokio::task::JoinSet<Result<()>>,
) -> Result<()> {
    let trigger = relay.shutdown_trigger().clone();
    tasks.spawn(relay.run());
    let mut result = Ok(());
    // Every task is node-scoped. Any exit (including a panic) starts the
    // same idempotent drain, and we keep joining through the first failure.
    while let Some(joined) = tasks.join_next().await {
        trigger.start();
        let next = joined.context("node task failed").and_then(|result| result);
        result = result.and(next);
    }
    result
}

#[cfg(test)]
mod test {
    use super::*;
    use base64::Engine;
    use std::{
        collections::{BTreeSet, HashMap},
        ffi::OsString,
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };

    pub(crate) fn prefixes(values: &[&str]) -> moq_net::Prefixes {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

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

    pub(crate) fn tls_request(leaf: &str, chain: &[&str]) -> moq_auth::Request {
        let mut request = moq_auth::Request::new("test", moq_auth::Transport::Quic, "/tenant-a");
        let mut peer = moq_auth::Peer::new("edge-a", leaf);
        peer.chain = chain.iter().map(|hash| (*hash).into()).collect();
        request.tls = Some(peer);
        request
    }

    #[test]
    fn raw_tokens_are_not_a_cli_option() {
        let error = Cli::parse([OsString::from("--token"), OsString::from("jwt")]).unwrap_err();
        assert!(error.contains("unrecognized argument"));
    }
    #[test]
    fn proxy_cli_forms_are_explicit_and_distinct_from_quic_listen() {
        let cli = Cli::parse([
            OsString::from("expose"),
            OsString::from("ssh"),
            OsString::from("127.0.0.1:22"),
            OsString::from("dial"),
            OsString::from("ssh"),
            OsString::from("--bind"),
            OsString::from("127.0.0.1:2222"),
            OsString::from("--listen"),
            OsString::from("0.0.0.0:443"),
        ])
        .unwrap();
        assert_eq!(cli.expose[0].path, "ssh");
        assert_eq!(cli.expose[0].target, "127.0.0.1:22");
        assert_eq!(cli.dial[0].bind, "127.0.0.1:2222");
        assert_eq!(cli.listen.as_deref(), Some("0.0.0.0:443"));

        let cli = Cli::parse([
            OsString::from("--expose=echo=127.0.0.1:9000"),
            OsString::from("--dial=127.0.0.1:9001=echo"),
            OsString::from("--allow-non-loopback"),
        ])
        .unwrap();
        assert_eq!(cli.expose[0].path, "echo");
        assert_eq!(cli.dial[0].path, "echo");
        assert!(cli.allow_non_loopback);

        let cli = Cli::parse([
            OsString::from("dial"),
            OsString::from("ssh"),
            OsString::from("--bind=127.0.0.1:2223"),
            OsString::from("--config"),
            OsString::from("node.toml"),
        ])
        .unwrap();
        assert_eq!(cli.dial[0].bind, "127.0.0.1:2223");
        assert_eq!(cli.config, Some(PathBuf::from("node.toml")));
    }
    #[test]
    fn dial_rejects_non_loopback_by_default() {
        let cli = Cli {
            dial: vec![DialMapping {
                path: "ssh".into(),
                bind: "0.0.0.0:2222".into(),
            }],
            ..Default::default()
        };
        let error = cli.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));
    }
    #[test]
    fn every_dial_bind_form_rejects_non_loopback_by_default() {
        let command = Cli::parse([
            OsString::from("dial"),
            OsString::from("ssh"),
            OsString::from("--bind"),
            OsString::from("0.0.0.0:2222"),
        ])
        .unwrap();
        let error = command.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));

        let option = Cli::parse([OsString::from("--dial=0.0.0.0:2222=ssh")]).unwrap();
        let error = option.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));

        let udp_option = Cli::parse([OsString::from("--dial=udp://0.0.0.0:2222=ssh")]).unwrap();
        let error = udp_option.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));

        let path =
            std::env::temp_dir().join(format!("kixel-loopback-config-{}", std::process::id()));
        std::fs::write(
            &path,
            "[[dial]]\npath = \"ssh\"\nbind = \"0.0.0.0:2222\"\nprotocol = \"udp\"\n",
        )
        .unwrap();
        let config = Cli {
            config: Some(path.clone()),
            ..Default::default()
        };
        let error = config.resolve().err().unwrap().to_string();
        std::fs::remove_file(path).unwrap();
        assert!(error.contains("not loopback"));
    }
    #[test]
    fn dial_config_is_loaded_as_kixel_settings() {
        let path = std::env::temp_dir().join(format!("kixel-dial-config-{}", std::process::id()));
        std::fs::write(
            &path,
            "[[dial]]\npath = \"ssh\"\nbind = \"127.0.0.1:2222\"\n",
        )
        .unwrap();
        let (_, settings) = load_file(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(settings.dial[0].path, "ssh");
        assert_eq!(settings.dial[0].bind, "127.0.0.1:2222");
    }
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
    fn cli_peer_can_pin_leaf_hashes_without_bearer_tokens() {
        let hash = "ab".repeat(32);
        let cli = Cli::parse([
            OsString::from("--peer"),
            OsString::from(format!("moqt://127.0.0.1:443,cert={hash}")),
        ])
        .unwrap();
        assert_eq!(cli.peers[0].url.as_deref(), Some("moqt://127.0.0.1:443"));
        assert_eq!(cli.peers[0].cert_hashes[0].as_str(), hash);
    }
    #[test]
    fn hashes_are_compared_canonically() {
        assert_eq!(normalize_hash(&"aa".repeat(32)).unwrap(), "aa".repeat(32));
        assert_eq!(
            normalize_hash(&format!("SHA256:{}", "AA:".repeat(32))).unwrap(),
            "aa".repeat(32)
        );
    }
    #[test]
    fn peer_admission_rejects_revoked_intermediate_before_matching_leaf() {
        let leaf = "11".repeat(32);
        let intermediate = "22".repeat(32);
        let policy = Policy {
            auth_key: None,
            peers: vec![peer_admission(&leaf)],
            revoked_certs: [intermediate.clone()].into_iter().collect(),
            kixel: true,
            active: Arc::new(Mutex::new(HashMap::new())),
        };
        assert!(
            policy
                .admit(&tls_request(&leaf, &[&leaf, &intermediate]))
                .is_err()
        );
    }
    #[test]
    fn peer_admission_grants_root_and_directional_kixel_rights() {
        let leaf = "33".repeat(32);
        let policy = Policy {
            auth_key: None,
            peers: vec![peer_admission(&leaf)],
            revoked_certs: BTreeSet::new(),
            kixel: true,
            active: Arc::new(Mutex::new(HashMap::new())),
        };
        let (grant, lease) = policy.admit(&tls_request(&leaf, &[&leaf])).unwrap();
        assert_eq!(grant.root.as_deref(), Some("tenant-a"));
        assert_eq!(grant.link, Some(moq_auth::Link::Peer));
        assert_eq!(grant.push, prefixes(&["push"]));
        assert_eq!(grant.listen, prefixes(&["listen"]));
        assert_eq!(grant.dial, prefixes(&["dial"]));
        assert!(lease.is_some());
    }

    #[test]
    fn kixel_push_limits_are_available_from_cli_and_config() {
        let cli = Cli::parse([
            OsString::from("--listen-cert"),
            OsString::from("listen.pem"),
            OsString::from("--listen-key"),
            OsString::from("listen.key"),
            OsString::from("--kixel-client-pushes"),
            OsString::from("3"),
            OsString::from("--kixel-client-push-groups"),
            OsString::from("4"),
            OsString::from("--kixel-client-push-buffer"),
            OsString::from("2KiB"),
            OsString::from("--kixel-peer-pushes"),
            OsString::from("5"),
            OsString::from("--kixel-peer-push-groups"),
            OsString::from("6"),
            OsString::from("--kixel-peer-push-buffer"),
            OsString::from("3KiB"),
        ])
        .unwrap()
        .resolve()
        .unwrap();
        assert_eq!(cli.relay.kixel.client.pushes, 3);
        assert_eq!(cli.relay.kixel.client.push_groups, 4);
        assert_eq!(
            cli.relay.kixel.client.push_buffer.resolve().unwrap(),
            Some(2 << 10)
        );
        assert_eq!(cli.relay.kixel.peer.pushes, 5);
        assert_eq!(cli.relay.kixel.peer.push_groups, 6);
        assert_eq!(
            cli.relay.kixel.peer.push_buffer.resolve().unwrap(),
            Some(3 << 10)
        );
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

        let limits = Cli {
            kixel_client_pushes: Some(3),
            listen_cert: Some(PathBuf::from("listen.pem")),
            listen_key: Some(PathBuf::from("listen.key")),
            ..Default::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(limits.relay.kixel.enabled, Some(true));
    }
    #[test]
    fn client_jwt_query_helpers_ignore_empty_values_but_detect_duplicates() {
        assert!(has_jwt_query(Some("jwt=")));
        assert_eq!(query_jwts(Some("a=1&jwt=one&jwt=two")), vec!["one", "two"]);
        assert_eq!(query_jwts(Some("a=1&jwt=")), Vec::<String>::new());
    }
    #[test]
    fn resolve_sets_upstream_and_peer_scopes_without_transit_defaults() {
        let token_path =
            std::env::temp_dir().join(format!("kixel-test-token-{}", std::process::id()));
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
        peer.subscribe = PrefixInput::One("tenant-a".into());
        let config = Cli {
            kixel: Some(true),
            upstreams: vec![upstream],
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
        std::fs::remove_file(token_path).unwrap();
        assert_eq!(config.relay.cluster.connect.len(), 2);
        let upstream = &config.relay.cluster.connect[0];
        assert!(upstream.upstream());
        assert_eq!(upstream.cost(), Some(UPSTREAM_COST));
        assert_eq!(upstream.dial(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.accept(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.import(), Some(&prefixes(&["tenant-a"])));
        assert_eq!(upstream.export(), Some(&prefixes(&["tenant-a"])));
        let peer = &config.relay.cluster.connect[1];
        assert!(!peer.upstream());
        assert_eq!(peer.cost(), Some(LOCAL_COST));
        assert_eq!(peer.dial(), Some(&moq_net::Prefixes::new()));
        assert_eq!(peer.accept(), Some(&moq_net::Prefixes::new()));
    }
    #[test]
    fn kixel_bool_accepts_detached_and_equals_values() {
        let detached = Cli::parse([OsString::from("--kixel"), OsString::from("false")]).unwrap();
        assert_eq!(detached.kixel, Some(false));
        let equals = Cli::parse([OsString::from("--kixel=false")]).unwrap();
        assert_eq!(equals.kixel, Some(false));
    }

    #[test]
    fn allow_non_loopback_false_stays_disabled() {
        let cli = Cli::parse([OsString::from("--allow-non-loopback=false")]).unwrap();
        assert!(!cli.allow_non_loopback);
    }

    #[test]
    fn raw_token_value_is_not_echoed() {
        let error = Cli::parse([OsString::from("--token=secret")]).unwrap_err();
        assert!(error.contains("unrecognized argument: --token"));
        assert!(!error.contains("secret"));
    }

    #[test]
    fn inbound_only_peer_from_toml_is_admission_only() {
        let path = std::env::temp_dir().join(format!(
            "kixel-inbound-peer-{}-{}.toml",
            std::process::id(),
            "test"
        ));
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
        std::fs::remove_file(path).unwrap();
        assert_eq!(node.policy.peers.len(), 1);
        assert_eq!(node.policy.peers[0].id, "edge");
        assert!(node.relay.cluster.connect.is_empty());
    }

    #[test]
    fn load_file_rejects_client_ca_roots_on_public_sections() {
        for (index, body) in [
            "[listen.tls]\nroot = [\"ca.pem\"]\n",
            "[web]\nroot = [\"ca.pem\"]\n",
            "[web.https]\nroot = [\"ca.pem\"]\n",
            "[auth]\nurl = \"https://auth.example\"\n",
            "[cluster]\nconnect = [\"https://peer.example\"]\n",
            "[cluster]\ntoken = \"cluster.jwt\"\n",
            "[cluster.api]\nurl = \"https://peers.example\"\n",
            "[cluster.lan]\nenabled = true\n",
        ]
        .into_iter()
        .enumerate()
        {
            let path = std::env::temp_dir().join(format!(
                "kixel-reject-{}-{}.toml",
                std::process::id(),
                index
            ));
            std::fs::write(&path, body).unwrap();
            let result = load_file(&path);
            std::fs::remove_file(path).unwrap();
            assert!(result.is_err(), "accepted forbidden TOML: {body}");
        }
    }

    #[test]
    fn load_file_covers_wrapper_and_relay_settings() {
        let path = std::env::temp_dir().join(format!(
            "kixel-load-file-{}-{}.toml",
            std::process::id(),
            "all"
        ));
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

[web.http]
listen = "127.0.0.1:8080"
"#,
        )
        .unwrap();
        let (relay, settings) = load_file(&path).unwrap();
        std::fs::remove_file(path).unwrap();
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
        assert_eq!(relay.web.http.listen.unwrap().to_string(), "127.0.0.1:8080");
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
            let path = std::env::temp_dir().join(format!(
                "kixel-kixel-setting-{}-{}.toml",
                std::process::id(),
                index
            ));
            std::fs::write(&path, body).unwrap();
            let (relay, settings) = load_file(&path).unwrap();
            std::fs::remove_file(path).unwrap();
            assert_eq!(
                settings.kixel.as_ref().and_then(KixelSetting::enabled),
                Some(enabled)
            );
            if index == "table-true" {
                assert_eq!(relay.kixel.client.tunnels, 7);
            }
        }
    }

    #[test]
    fn overlapping_peer_leases_have_independent_handles_and_consumers() {
        let leaf = "44".repeat(32);
        let policy = Policy {
            auth_key: None,
            peers: vec![peer_admission(&leaf)],
            revoked_certs: BTreeSet::new(),
            kixel: true,
            active: Arc::new(Mutex::new(HashMap::new())),
        };
        let (_, first) = policy.admit(&tls_request(&leaf, &[&leaf])).unwrap();
        let (_, second) = policy.admit(&tls_request(&leaf, &[&leaf])).unwrap();
        let Some((first_handle, _, first_chain, first_producer, first_consumer)) = first else {
            panic!("first lease")
        };
        let Some((second_handle, _, second_chain, second_producer, second_consumer)) = second
        else {
            panic!("second lease")
        };
        assert_ne!(first_handle, second_handle);
        assert_eq!(first_chain, second_chain);
        let mut active = policy.active.lock().unwrap();
        active.insert(
            first_handle,
            super::policy::ActiveLease {
                leaf: leaf.clone(),
                original_expiry: None,
                id: "edge-a".into(),
                chain: first_chain,
                producer: first_producer,
                grant: moq_auth::Grant::new(prefixes(&["pub"]), prefixes(&["sub"])),
            },
        );
        active.insert(
            second_handle,
            super::policy::ActiveLease {
                leaf: leaf.clone(),
                original_expiry: None,
                id: "edge-a".into(),
                chain: second_chain,
                producer: second_producer,
                grant: moq_auth::Grant::new(prefixes(&["pub"]), prefixes(&["sub"])),
            },
        );
        drop(active);
        assert_eq!(policy.matching_handles(Some("edge-a"), None).len(), 2);
        assert!(
            first_consumer
                .poll_closed(&kio::Waiter::noop())
                .is_pending()
        );
        assert!(
            second_consumer
                .poll_closed(&kio::Waiter::noop())
                .is_pending()
        );
        assert_eq!(
            policy.renew_matching(
                Some("edge-a"),
                None,
                kio::clock::Wall::UNIX_EPOCH + Duration::from_secs(60),
            ),
            2
        );
        assert_eq!(
            policy.revoke_matching(None, Some(&leaf), moq_auth::lease::Reason::Reconnect),
            2
        );
    }
}

#[cfg(test)]
#[path = "integration.rs"]
mod integration;
