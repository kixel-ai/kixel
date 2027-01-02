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
