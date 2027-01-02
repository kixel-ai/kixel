//! The independent codec oracle also checks rejection of non-canonical padding
//! and trailing bits. The MoQ schema still determines which JSON objects count.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use proptest::prelude::*;

proptest! {
    #[test]
    fn jwt_payload_matches_the_unpadded_codec(
        payload in prop_oneof![
            "[a-zA-Z0-9_=/+-]{0,80}",
            ".*",
            any::<Vec<u8>>().prop_map(|bytes| URL_SAFE_NO_PAD.encode(bytes)),
        ]
    ) {
        let token = format!("header.{payload}.signature");
        let segment = payload.split('.').next().unwrap();
        let actual = kixel_config::token_payload(&token);
        let expected = URL_SAFE_NO_PAD.decode(segment);
        match expected {
            Ok(bytes) => prop_assert_eq!(actual.unwrap(),bytes),
            Err(error) => {
                prop_assert!(actual.is_err());
                prop_assert_eq!(token_root(&token).unwrap_err().root_cause().to_string(),error.to_string());
            }
        }
    }

    #[test]
    fn token_roots_follow_the_moq_schema(root in any::<String>()) {
        let document = serde_json::json!({"root":root});
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&document).unwrap());
        prop_assert_eq!(token_root(&format!("x.{payload}")).unwrap(),root);
        let unknown = URL_SAFE_NO_PAD.encode(br#"{"rot":"typo"}"#);
        let invalid = format!("x.{unknown}");
        prop_assert!(token_root(&invalid).is_err());
    }
}

#[test]
fn revoked_pins_never_turn_into_an_unpinned_connection() {
    let a = "ab".repeat(32);
    let b = "cd".repeat(32);
    let mut cli = crate::test::parse(
        [
            "--listen-cert=cert",
            "--listen-key=key",
            "--mesh-ca=ca",
            "--peer-cert=mesh",
            "--peer-key=key",
            &format!("--peer=moqt://relay,cert={a},cert={b}"),
            &format!("--revoked-cert=SHA256:{}", a.to_uppercase()),
        ]
        .map(std::ffi::OsString::from),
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
fn cargo_and_rattle_share_the_moq_revision() {
    let manifest: toml::Table = toml::from_str(include_str!("../../../../snek.toml")).unwrap();
    let rev = manifest["external"]["kixel_net"]["rev"].as_str().unwrap();
    let lock: toml::Table = toml::from_str(include_str!("../../../../Cargo.lock")).unwrap();
    for name in ["kixel-net", "moq-net", "moq-auth"] {
        let package = lock["package"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(
            package["source"]
                .as_str()
                .unwrap()
                .split_once('#')
                .unwrap()
                .1,
            rev,
            "{name}"
        );
    }
}

fn check_query(query: &[u8]) {
    let expected = url::form_urlencoded::parse(query).any(|(name, _)| name == "jwt");
    let actual = kixel_config::ensure_secure_url(b"moqt", query, false, false);
    assert_eq!(matches!(actual, Err(UrlError::Jwt)), expected, "{query:?}");
}

#[test]
fn every_form_encoding_of_jwt_is_refused_only_as_a_name() {
    for j in ["j", "%6a", "%6A"] {
        for w in ["w", "%77"] {
            for t in ["t", "%74"] {
                let name = format!("{j}{w}{t}");
                for q in [
                    name.clone(),
                    format!("&{name}&"),
                    format!("a=1&{name}=2"),
                    format!("a={name}&{name}%26&{name}=&"),
                    format!("+{name}&{name}+&a={name}&{name}%3d"),
                ] {
                    check_query(q.as_bytes());
                }
            }
        }
    }
}

proptest! {
    #[test]
    fn query_names_match_the_form_decoder(query in prop_oneof![
        any::<Vec<u8>>(),
        "[%6Aa74jwt&=+]{0,20}(j|%6a|%6A)(w|%77)(t|%74)[=&+%jwt]{0,12}".prop_map(String::into_bytes)
    ]) {
        check_query(&query);
    }

    #[test]
    fn shared_paths_match_the_relay(
        text in prop_oneof![".*", r"[a*/\\]{0,35}", "(a/){0,40}b"],
        other in r"[a*/\\]{0,20}",
    ) {
        let prefix = text.parse::<moq_auth::Prefix>();
        prop_assert_eq!(kixel_config::prefix(&text).map_err(prefix_error), prefix.as_ref().map(|p| p.as_str()).map_err(Clone::clone));
        let actual = kixel_config::token_root(Ok(kixel_config::Claims {root:text.clone()}), &other);
        prop_assert_eq!(actual.is_ok(), text.is_empty() || other.is_empty() || prefix.is_ok_and(|p| p.overlaps(&other)));
        let path = moq_net::Path::new(&text);
        prop_assert_eq!(kixel_config::proxy_path(&text).is_ok(), !text.is_empty() && path.is_ok());
        if !text.is_empty() {
            prop_assert_eq!(proxy_path(&text).map_err(|e| e.root_cause().to_string()), path.map_err(|e|e.to_string()));
        }
    }
}

#[test]
fn claims_require_the_full_moq_schema_before_exposing_the_root() {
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
        let expected = serde_json::from_str::<moq_auth::Claims>(json).unwrap_err();
        let actual = token_root(&token).unwrap_err();
        assert_eq!(actual.root_cause().to_string(), expected.to_string());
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
