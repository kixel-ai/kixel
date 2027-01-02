use super::*;
use crate::test::parse;
use proptest::prelude::*;

#[test]
fn raw_tokens_are_not_a_cli_option() {
    let error = Cli::parse([OsString::from("--token"), OsString::from("jwt")]).unwrap_err();
    assert!(error.contains("unrecognized argument"));
}
#[test]
fn cli_peer_can_pin_leaf_hashes_without_bearer_tokens() {
    let hash = "ab".repeat(32);
    let cli = parse([
        OsString::from("--peer"),
        OsString::from(format!("moqt://127.0.0.1:443,cert={hash}")),
    ]);
    assert_eq!(cli.peers[0].url.as_deref(), Some("moqt://127.0.0.1:443"));
    assert_eq!(cli.peers[0].cert_hashes[0].as_str(), hash);
}
#[test]
fn raw_token_value_is_not_echoed() {
    let error = Cli::parse([OsString::from("--token=secret")]).unwrap_err();
    assert!(error.contains("unrecognized argument: --token"));
    assert!(!error.contains("secret"));
}

#[test]
fn boolean_flags_only_take_attached_values() {
    for flag in ["--kixel", "--allow-non-loopback"] {
        assert!(Cli::parse([flag, "false"].map(Into::into)).is_err());
    }
    let cli = parse(["--kixel", "--allow-non-loopback", "--listen", "127.0.0.1:0"].map(Into::into));
    assert_eq!(cli.kixel, Some(true));
    assert_eq!(cli.allow_non_loopback, Some(true));
    assert_eq!(cli.listen.as_deref(), Some("127.0.0.1:0"));
    let cli = parse(["--kixel=false", "--allow-non-loopback=false"].map(Into::into));
    assert_eq!(cli.kixel, Some(false));
    assert_eq!(cli.allow_non_loopback, Some(false));
}

#[test]
fn proxy_flags_repeat_without_rewriting_values() {
    assert!(Cli::parse(["expose", "ssh", "host:22"].map(Into::into)).is_err());
    assert!(Cli::parse(["dial", "ssh", "--bind", "127.0.0.1:22"].map(Into::into)).is_err());
    let cli = parse(
        [
            "--config",
            "expose",
            "--token-file",
            "dial",
            "--listen",
            "0.0.0.0:443",
            "--expose",
            "ssh=host:22",
            "--expose=dns=udp://localhost:53",
            "--dial=127.0.0.1:2222=ssh",
            "--dial",
            "udp://127.0.0.1:5353=dns",
        ]
        .map(Into::into),
    );
    assert_eq!(cli.config, Some("expose".into()));
    assert_eq!(cli.token_file, Some("dial".into()));
    assert_eq!(cli.listen.as_deref(), Some("0.0.0.0:443"));
    assert_eq!(cli.expose[0].path, "ssh");
    assert_eq!(cli.dial[1].path, "dns");
    assert_eq!(cli.expose[1].target, "udp://localhost:53");
    assert_eq!(cli.dial[0].bind, "127.0.0.1:2222");
}

#[test]
fn empty_token_env_leaves_file_settings_in_effect() {
    let cli = UsageCli::parse_from(&[])
        .unwrap()
        .into_cli(false, Some(OsString::new()))
        .unwrap();
    assert!(cli.token_file.is_none());
}

#[test]
fn explicit_empty_token_flag_is_preserved_even_with_empty_env() {
    let flag = OsString::from("--token-file=");
    let cli = UsageCli::parse_from(&[flag.as_os_str()])
        .unwrap()
        .into_cli(true, Some(OsString::new()))
        .unwrap();
    assert_eq!(cli.token_file, Some(PathBuf::new()));
}

#[test]
fn help_and_version_reject_attached_values() {
    for flag in ["--help", "--version"] {
        for attached in [format!("{flag}=foo"), format!("{flag}=")] {
            let error = Cli::parse([OsString::from(&attached)]).unwrap_err();
            assert_eq!(error, format!("unexpected value for {flag}"));
            assert!(!error.contains("foo"));
        }
    }
}

#[test]
fn help_and_version_are_answers() {
    for flag in ["--help", "-h", "--version", "-V"] {
        let Parsed::Answer(text) = Cli::parse([flag.into()]).unwrap() else {
            panic!("expected answer")
        };
        if matches!(flag, "--version" | "-V") {
            assert_eq!(text, concat!("kixel ", env!("CARGO_PKG_VERSION")));
        } else {
            assert!(text.contains("--dial") && text.contains("--expose"));
        }
    }
}

proptest! {
    #[test]
    fn token_diagnostic_is_independent_of_secret(secret in any::<String>(), prefix in prop::collection::vec(any::<String>(), 0..4)) {
        let args = prefix.into_iter().chain([format!("--token={secret}")]).map(Into::into);
        prop_assert_eq!(Cli::parse(args).unwrap_err(), "unrecognized argument: --token");
    }

    #[test]
    fn undeclared_kixel_names_trigger_environment_refusal(suffix in "[A-Z0-9_]{1,32}") {
        let name = format!("KIXEL_{suffix}");
        let known = ["KIXEL_TOKEN_FILE", "KIXEL_CONTROL_TOKEN", "KIXEL_INSTALL_DIR"];
        prop_assume!(!known.contains(&name.as_str()));
        // Exercise the parser's classifier without changing the process environment.
        let unknown = usage_rs::env::unknown(
            UsageCli::spec().root,
            "KIXEL_",
            &known[1..],
            known.into_iter().chain([name.as_str()]).map(OsStr::new),
        );
        prop_assert_eq!(unknown, [name]);
    }
}

#[cfg(unix)]
#[test]
fn invalid_utf8_urls_are_not_quoted() {
    use std::os::unix::ffi::OsStringExt;
    for flag in ["--upstream", "--peer", "--control"] {
        let mut arg = format!("{flag}=https://secret@relay/").into_bytes();
        arg.push(0xff);
        let error = Cli::parse([OsString::from_vec(arg)]).unwrap_err();
        assert!(error.contains(flag) && !error.contains("secret"), "{error}");
    }
}
