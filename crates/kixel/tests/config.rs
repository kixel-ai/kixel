//! Exercise refusal before a node can open a listener or contact a peer.
use std::process::Command;

const SECRET: &str = "never-echo-this";

fn refuse(args: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_kixel"))
        .env_clear()
        .env("KIXEL_CONTROL_TOKEN", SECRET)
        .env("XDG_STATE_HOME", dir.path())
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains(SECRET), "{error}");
    assert!(!error.starts_with("Error: error:"), "{error}");
    error
}

#[test]
fn inline_tokens_preempt_other_diagnostics_and_help() {
    for flag in ["--token", "--control-token"] {
        let token = format!("{flag}={SECRET}");
        for first in ["--", "--listen", "unexpected", "--help", "--version"] {
            assert_eq!(
                refuse(&[first, &token]),
                format!("Error: unrecognized argument: {flag}\n")
            );
        }
    }
}

#[test]
fn help_and_version_reject_attached_values_without_echoing_secrets() {
    for flag in ["--help", "--version"] {
        for attached in [format!("{flag}={SECRET}"), format!("{flag}=")] {
            assert_eq!(
                refuse(&[&attached]),
                format!("Error: unexpected value for {flag}\n")
            );
        }
    }
}

#[test]
fn cli_diagnostics_never_double_prefix_error() {
    for args in [
        &["--unknown"][..],
        &["--listen"],
        &["unexpected"],
        &["--listen=127.0.0.1:0", "--listen=127.0.0.1:1"],
        &["--kixel=maybe"],
    ] {
        let error = refuse(args);
        assert!(error.starts_with("Error: "), "{args:?}: {error}");
    }
}

#[test]
fn encoded_jwt_query_names_are_refused() {
    for name in ["%6Awt", "%6a%77%74", "j%77t", "jwt"] {
        let url = format!("https://relay.example/?other=1&{name}={SECRET}");
        for flag in ["--upstream", "--peer"] {
            let error = refuse(&[
                "--listen-cert=cert",
                "--listen-key=key",
                "--mesh-ca=ca",
                "--peer-cert=mesh",
                "--peer-key=key",
                flag,
                &url,
            ]);
            assert!(error.contains("peer URL cannot carry a JWT"), "{error}");
        }
    }
}

#[test]
fn plaintext_and_userinfo_are_refused_before_token_lookup() {
    for (url, why) in [
        ("http://relay.example/", "peer URL must use TLS"),
        (
            "https://never-echo-this@relay.example/",
            "peer URL cannot carry userinfo",
        ),
        (
            "moqt://:never-echo-this@relay.example/",
            "peer URL cannot carry userinfo",
        ),
    ] {
        let error = refuse(&["--listen-cert=cert", "--listen-key=key", "--upstream", url]);
        assert!(error.contains(why), "{error}");
    }
}

#[test]
fn control_cannot_inherit_static_inputs() {
    let hash = "ab".repeat(32);
    for flag in [
        "--peer=tls://relay",
        "--upstream=moqt://relay",
        "--auth-key=auth",
        "--mesh-ca=ca",
        "--peer-cert=cert",
        "--peer-key=key",
        "--token-file=jwt",
        "--kixel=false",
        &format!("--revoked-cert={hash}"),
    ] {
        let error = refuse(&[
            "--control=https://example.com/v1/projects/p/sites/s/nodes/n",
            flag,
        ]);
        assert!(error.contains("--control owns peers"), "{flag}: {error}");
    }
}

#[test]
fn wildcard_and_mapped_dial_binds_need_explicit_permission() {
    for bind in ["0.0.0.0:0", "udp://[::]:0", "[::ffff:127.0.0.1]:1234"] {
        let error = refuse(&[&format!("--dial={bind}=test")]);
        assert!(error.contains("is not loopback"), "{error}");
    }
}

#[test]
fn malformed_urls_and_missing_tokens_do_not_expose_credentials() {
    let url = format!("https://user:{SECRET}@bad host/?jwt={SECRET}");
    assert!(refuse(&["--", &url]).contains("unexpected positional argument"));
    for flag in ["--peer", "--upstream"] {
        let error = refuse(&[
            "--listen-cert=cert",
            "--listen-key=key",
            "--mesh-ca=ca",
            "--peer-cert=mesh",
            "--peer-key=key",
            flag,
            &url,
        ]);
        assert!(error.contains("invalid peer URL"), "{error}");
    }
    let error = refuse(&[
        "--listen-cert=cert",
        "--listen-key=key",
        &format!("--upstream=https://relay.example/?token={SECRET}"),
    ]);
    assert!(error.contains("needs token_file"), "{error}");
}

#[test]
fn config_and_key_errors_do_not_quote_file_contents() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("input");
    for (args, body, why) in [
        (
            vec!["--config"],
            format!("# settings\npeer = ['https://relay/?jwt={SECRET}'"),
            "at line 2",
        ),
        (
            vec!["--config"],
            format!("[kixel]\nenabled = '{SECRET}'"),
            "invalid relay configuration at kixel.enabled",
        ),
        (
            vec!["--listen-cert=cert", "--listen-key=key", "--auth-key"],
            format!(r#"{{"kty":"oct","alg":"{SECRET}"}}"#),
            "failed to load --auth-key",
        ),
    ] {
        std::fs::write(&file, body).unwrap();
        let mut full = args;
        full.push(file.to_str().unwrap());
        let error = refuse(&full);
        assert!(error.contains(why), "{error}");
    }
}

#[test]
fn invalid_upstream_tokens_do_not_disclose_claims() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    for (claims, why) in [
        (format!(r#"{{"{SECRET}":true}}"#), "not a MoQ claims object"),
        (format!(r#"{{"root":"{SECRET}/*"}}"#), "invalid token root"),
        (
            format!(r#"{{"root":"{SECRET}"}}"#),
            "does not overlap URL root",
        ),
    ] {
        let token = format!("header.{}.{SECRET}", URL_SAFE_NO_PAD.encode(claims));
        std::fs::write(&file, token).unwrap();
        let error = refuse(&[
            "--listen-cert=cert",
            "--listen-key=key",
            "--upstream=https://relay.example/tenant",
            "--token-file",
            file.to_str().unwrap(),
        ]);
        assert!(error.contains(why), "{error}");
    }
}

#[test]
fn headless_and_public_listener_contradictions_are_refused() {
    moq_tokio::crypto::install_default();
    let dir = tempfile::tempdir().unwrap();
    let auth_key = dir.path().join("auth.jwk");
    moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None)
        .unwrap()
        .verifying()
        .unwrap()
        .to_file(&auth_key)
        .unwrap();
    let auth_flag = format!("--auth-key={}", auth_key.display());
    let disabled = dir.path().join("disabled.toml");
    std::fs::write(
        &disabled,
        "cluster_listen = '127.0.0.1:0'\nmesh_ca = ['ca.pem']\npeer_cert = 'a.pem'\npeer_key = 'a.key'\n[listen]\nenabled = false\n",
    )
    .unwrap();
    let disabled = disabled.to_str().unwrap();

    for (args, why) in [
        (&[][..], "headless mode"),
        (&["--expose=ssh=127.0.0.1:22"], "headless mode"),
        (&["--dial=127.0.0.1:2222=ssh"], "headless mode"),
        (
            &[
                "--cluster-listen=127.0.0.1:0",
                "--mesh-ca=ca.pem",
                "--peer-cert=a.pem",
                "--peer-key=a.key",
                &auth_flag,
            ],
            "public listener is disabled",
        ),
        (
            &["--config", disabled, "--listen-cert=pub.pem"],
            "public listener is disabled",
        ),
        (
            &["--config", disabled, "--listen-key=pub.key"],
            "public listener is disabled",
        ),
        (
            &["--config", disabled, &auth_flag],
            "public listener is disabled",
        ),
        (
            &[
                "--cluster-listen=127.0.0.1:0",
                "--mesh-ca=ca.pem",
                "--peer-cert=a.pem",
                "--peer-key=a.key",
                "--listen=127.0.0.1:0",
            ],
            "public listener needs",
        ),
        (
            &[
                "--cluster-listen=127.0.0.1:0",
                "--mesh-ca=ca.pem",
                "--peer-cert=a.pem",
                "--peer-key=a.key",
                "--listen=127.0.0.1:0",
                "--listen-cert=pub.pem",
            ],
            "public listener needs",
        ),
    ] {
        let error = refuse(args);
        assert!(error.contains(why), "{args:?}: {error}");
    }
}
