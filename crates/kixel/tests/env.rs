//! The `KIXEL_*` environment contract. Each case runs the real binary, so no
//! test changes the environment of its own process.

use std::{
    ffi::OsStr,
    process::{Command, Output},
};

const SECRET: &str = "s3cr3t-value";
const CONTROL: &str = "--control=https://kixel.example/v1/projects/p/sites/s/nodes/n";
const LISTEN: [&str; 2] = ["--listen-cert=public.pem", "--listen-key=public.key"];
/// Past parsing, an idle node without a public listener or mesh path always stops here.
const PARSED: &str = "headless mode (public listener disabled) requires";

fn kixel<V: AsRef<OsStr>>(env: &[(&str, V)], args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kixel"))
        .env_clear()
        .envs(env.iter().map(|(name, value)| (name, value)))
        .args(args)
        .output()
        .unwrap()
}

fn refusal<V: AsRef<OsStr>>(env: &[(&str, V)], args: &[&str]) -> String {
    let output = kixel(env, args);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.starts_with("Error: error:"), "{error}");
    error
}

/// The error from a node whose upstream needs the configured token file.
fn upstream<V: AsRef<OsStr>>(env: &[(&str, V)], args: &[&str]) -> String {
    let upstream = ["--upstream=https://upstream.example/"];
    refusal(env, &[&LISTEN[..], &upstream[..], args].concat())
}

#[test]
fn known_variables_are_accepted() {
    for name in [
        "KIXEL_CONTROL_TOKEN",
        "KIXEL_INSTALL_DIR",
        "KIXEL_TOKEN_FILE",
    ] {
        let error = refusal(&[(name, SECRET)], &[]);
        assert!(error.contains(PARSED), "{name}: {error}");
    }
    // Only the prefix is reserved.
    let error = refusal(&[("KIXELS", SECRET), ("MY_KIXEL_TOKEN", SECRET)], &[]);
    assert!(error.contains(PARSED), "{error}");
}

#[test]
fn every_unknown_variable_is_named_without_its_value() {
    let error = refusal(
        &[
            ("KIXEL_CONTROL_TOKN", SECRET),
            ("KIXEL_SERVICE_HOST", SECRET),
            ("KIXEL_CONTROL_TOKEN", SECRET),
        ],
        &LISTEN,
    );
    assert!(error.contains("unknown environment variables"), "{error}");
    assert!(error.contains("KIXEL_CONTROL_TOKN") && error.contains("KIXEL_SERVICE_HOST"));
    assert!(!error.contains("KIXEL_CONTROL_TOKEN"), "{error}");
    assert!(!error.contains(SECRET), "{error}");
}

#[test]
fn help_documents_variables_even_beside_a_typo() {
    let env = [
        ("KIXEL_TYPO", SECRET),
        ("KIXEL_TOKEN_FILE", SECRET),
        ("KIXEL_CONTROL_TOKEN", SECRET),
    ];
    for flag in ["-h", "--help"] {
        let output = kixel(&env, &[flag]);
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("KIXEL_TOKEN_FILE") && text.contains("KIXEL_CONTROL_TOKEN"));
        assert!(!text.contains(SECRET) && !text.contains("--control-token "));
    }
}

#[test]
fn diagnostics_never_echo_a_token() {
    let invalid = format!("{SECRET}\n");
    for token in [SECRET, &invalid] {
        let attached = [
            format!("--token={token}"),
            format!("--control-token={token}"),
        ];
        for args in [
            &["--token", token][..],
            &["--control-token", token],
            &[&attached[0]],
            &[&attached[1]],
            &["--unknown"],
            &["--kixel=maybe"],
            &["--control"],
            // Without HOME, control stops before it contacts anything.
            &[CONTROL],
        ] {
            let error = refusal(&[("KIXEL_CONTROL_TOKEN", token)], args);
            assert!(!error.contains(SECRET), "{args:?}: {error}");
        }
    }
}

#[test]
fn raw_tokens_after_separator_are_redacted() {
    for flag in ["--token", "--control-token"] {
        let attached = format!("{flag}={SECRET}");
        for (args, diagnostic) in [
            (
                &["--", flag, SECRET][..],
                "unexpected positional argument".to_owned(),
            ),
            (&["--", &attached], format!("unrecognized argument: {flag}")),
        ] {
            let error = refusal::<&str>(&[], args);
            assert!(!error.contains(SECRET), "{error}");
            assert!(error.contains(&diagnostic), "{error}");
        }
    }
}

#[test]
fn invalid_control_token_files_never_echo_contents() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("malformed.token");
    std::fs::write(&malformed, format!("{SECRET}\nmore")).unwrap();
    let malformed_flag = format!("--control-token-file={}", malformed.display());
    let error = refusal::<&str>(&[], &[CONTROL, &malformed_flag]);
    assert!(error.contains("invalid control token"), "{error}");
    assert!(!error.contains(SECRET), "{error}");

    let non_utf8 = dir.path().join("non-utf8.token");
    let mut bytes = SECRET.as_bytes().to_vec();
    bytes.push(0xff);
    std::fs::write(&non_utf8, &bytes).unwrap();
    let non_utf8_flag = format!("--control-token-file={}", non_utf8.display());
    let error = refusal::<&str>(&[], &[CONTROL, &non_utf8_flag]);
    assert!(error.contains("failed to read token file"), "{error}");
    assert!(!error.contains(SECRET), "{error}");
}

#[test]
fn control_refuses_upstream_token_file_without_echoing_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let upstream_token = dir.path().join(SECRET);
    std::fs::write(&upstream_token, SECRET).unwrap();
    let error = refusal(
        &[
            ("XDG_STATE_HOME", dir.path().as_os_str()),
            ("KIXEL_CONTROL_TOKEN", OsStr::new(SECRET)),
            ("KIXEL_TOKEN_FILE", upstream_token.as_os_str()),
        ],
        &[CONTROL],
    );
    assert!(error.contains("--control owns"), "{error}");
    assert!(!error.contains(SECRET), "{error}");
}

#[cfg(unix)]
#[test]
fn values_that_are_not_utf8_are_read_or_refused_unquoted() {
    use std::os::unix::ffi::OsStrExt;

    let mut token = SECRET.as_bytes().to_vec();
    token.push(0xff);
    let error = refusal(
        &[("KIXEL_CONTROL_TOKEN", OsStr::from_bytes(&token))],
        &["--control=https://kixel.example/v1/projects/p/sites/s/nodes/n"],
    );
    assert!(
        error.contains("KIXEL_CONTROL_TOKEN is not UTF-8"),
        "{error}"
    );
    assert!(!error.contains(SECRET), "{error}");

    let error = upstream(
        &[("KIXEL_TOKEN_FILE", OsStr::from_bytes(b"/missing/\xff"))],
        &[],
    );
    assert!(
        error.contains("failed to read token file /missing/"),
        "{error}"
    );
}

#[test]
fn token_file_precedence_is_flag_then_environment_then_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    std::fs::write(&config, "token_file = '/missing/config'").unwrap();
    let config = format!("--config={}", config.display());
    let read = |env: &str, args: &[&str]| upstream(&[("KIXEL_TOKEN_FILE", env)], args);
    for (env, args, path) in [
        (
            "/missing/env",
            &["--token-file=/missing/flag", &config][..],
            "flag",
        ),
        ("", &["--token-file=/missing/flag", &config], "flag"),
        ("/missing/env", &[&config], "env"),
        ("", &[&config], "config"),
    ] {
        let error = read(env, args);
        let expected = format!("failed to read token file /missing/{path}");
        assert!(error.contains(&expected), "{error}");
    }
    assert!(read("", &[]).contains("needs token_file or KIXEL_TOKEN_FILE"));
    // An empty flag is a mistake, not a way to ask for the environment or file,
    // even when KIXEL_TOKEN_FILE is itself empty.
    for env in ["/missing/env", ""] {
        for args in [
            &["--token-file=", &config][..],
            &["--token-file", "", &config],
        ] {
            let error = read(env, args);
            assert!(error.contains("failed to read token file"), "{error}");
            assert!(!error.contains("/missing"), "{error}");
        }
    }
}

#[test]
fn undeclared_kixel_variables_are_refused_without_values() {
    for name in [
        "KIXEL_A",
        "KIXEL_TOKEN",
        "KIXEL_FOO_BAR",
        "KIXEL_CONTROL_TOKEN_FILE",
        "KIXEL_123",
    ] {
        let error = refusal(&[(name, SECRET)], &LISTEN);
        assert!(
            error.contains("unknown environment variable"),
            "{name}: {error}"
        );
        assert!(error.contains(name), "{name}: {error}");
        assert!(!error.contains(SECRET), "{name}: {error}");
    }
}
