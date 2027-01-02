//! End-to-end tests of second-signal immediate exit against the real `kixel` binary
//! in both static and control modes.

#![cfg(unix)]

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr, UdpSocket},
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    response::{Sse, sse::Event},
    routing::{get, post},
};
use futures_util::StreamExt;
use moq_auth::{Algorithm, Claims, Prefix, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType,
};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpListener,
    process::Command,
    sync::watch,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(10);

fn generate_certs(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(DnType::CommonName, "kixel signal test ca");
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root_params, root_key);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::new(["localhost".to_owned()]).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("public.pem");
    let key_path = dir.join("public.key");
    std::fs::write(&ca_path, root_cert.pem()).unwrap();
    std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
    std::fs::write(
        &key_path,
        pem::encode(&pem::Pem::new("PRIVATE KEY", leaf_key.serialized_der())),
    )
    .unwrap();
    (ca_path, cert_path, key_path)
}

fn tenant_jwt(signing: &SigningKey) -> String {
    signing
        .sign(
            &Claims::default()
                .with_root("tenant-a")
                .with_subscribe(["cam".parse::<Prefix>().unwrap()])
                .with_expires(kio::clock::Wall::now() + Duration::from_secs(900)),
        )
        .unwrap()
        .to_string()
}

fn client_for(ca_path: &Path, jwt: &str) -> moq_tokio::Client {
    let mut config = moq_tokio::connect::Config::default();
    config.bind = Some("127.0.0.1:0".parse().unwrap());
    config.version = vec!["moq-lite-07".parse().unwrap()];
    config.tls.root = vec![ca_path.to_owned()];
    config.tls.system_roots = Some(false);
    config
        .init(Default::default())
        .unwrap()
        .with_credentials(vec![jwt.parse().unwrap()])
        .with_reconnect(false)
}

fn send_sigterm(child: &tokio::process::Child) {
    let pid = Pid::from_raw(child.id().expect("child pid") as i32).expect("valid pid");
    kill_process(pid, Signal::TERM).expect("send SIGTERM");
}

async fn wait_listening_port(stderr: tokio::process::ChildStderr) -> SocketAddr {
    let mut lines = BufReader::new(stderr).lines();
    let mut seen = Vec::new();
    let addr = timeout(WAIT, async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("listening")
                && line.contains("quic")
                && let Some(rest) = line.split("addr=").nth(1)
            {
                let addr_str = rest.split_whitespace().next().unwrap();
                return addr_str.parse::<SocketAddr>().unwrap();
            }
            seen.push(line);
        }
        panic!(
            "kixel exited before logging public quic listener address:\n{}",
            seen.join("\n")
        );
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for kixel to start listening; stderr:\n{}",
            seen.join("\n")
        )
    });
    // Keep draining stderr so child log writes never hit EPIPE.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    addr
}

async fn exercise_second_sigterm(
    mut child: tokio::process::Child,
    public: SocketAddr,
    ca_path: &Path,
    jwt: &str,
) {
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .unwrap();

    // Connect an external client that stays open across GOAWAY (reconnect=true
    // keeps the draining session alive while handover attempts are refused),
    // holding the 1-minute Phase-1 drain open.
    let origin = moq_tokio::origin::spawn();
    let held = timeout(
        WAIT,
        client_for(ca_path, jwt)
            .with_reconnect(true)
            .with_subscriber(origin.clone())
            .connect(url.clone()),
    )
    .await
    .expect("initial connect timeout")
    .expect("initial client connect");
    // Wait for the server's initial route sync (which arrives strictly after
    // SERVER_SETUP and admission) before reading `peer_implementation` or
    // sending SIGTERM.
    let routes = origin.consume().routes();
    timeout(WAIT, kio::wait(|waiter| routes.poll_synced(waiter)))
        .await
        .expect("route sync timed out");
    assert_eq!(
        held.monitor().peer_implementation().as_deref(),
        Some(concat!("kixel/", env!("CARGO_PKG_VERSION")))
    );

    // First SIGTERM starts Phase 1: new external clients must be refused immediately,
    // while the process stays alive draining `held`.
    send_sigterm(&child);
    timeout(WAIT, async {
        loop {
            if client_for(ca_path, jwt).connect(url.clone()).await.is_err() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first SIGTERM did not refuse new external clients");
    assert!(
        child.try_wait().unwrap().is_none(),
        "process exited on first SIGTERM while external client was still draining"
    );

    // Second SIGTERM must cut the 1-minute drain short immediately.
    let started = Instant::now();
    send_sigterm(&child);
    let status = timeout(WAIT, child.wait())
        .await
        .expect("second SIGTERM stalled instead of exiting immediately")
        .expect("wait on kixel child");
    assert!(
        status.success(),
        "expected clean exit after second SIGTERM, got {status}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "second SIGTERM took too long: {:?}",
        started.elapsed()
    );
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_sigterm_exits_immediately_in_static_mode() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();

    let dir = tempfile::tempdir().unwrap();
    let (ca_path, cert_path, key_path) = generate_certs(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let auth_key = dir.path().join("auth.jwk");
    signing.verifying().unwrap().to_file(&auth_key).unwrap();
    let jwt = tenant_jwt(&signing);

    let config_path = dir.path().join("node.toml");
    std::fs::write(
        &config_path,
        format!(
            "drain_timeout = '1m'\nauth_key = {:?}\n[listen]\nbind = '127.0.0.1:0'\n[listen.tls]\ncert = [{:?}]\nkey = [{:?}]\n[log]\nlevel = 'info'\n",
            auth_key.display(),
            cert_path.display(),
            key_path.display(),
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_kixel"))
        .env("NO_COLOR", "1")
        .arg("--config")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn kixel binary");
    let stderr = child.stderr.take().unwrap();
    let public = wait_listening_port(stderr).await;

    exercise_second_sigterm(child, public, &ca_path, &jwt).await;
}

fn is_private_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || (a == 100 && (64..=127).contains(&b))
}

fn find_private_ipv4() -> IpAddr {
    if_addrs::get_if_addrs()
        .expect("list network interfaces")
        .into_iter()
        .find_map(|iface| match iface.ip() {
            IpAddr::V4(ip) if !ip.is_loopback() && is_private_lan_ipv4(ip) => Some(IpAddr::V4(ip)),
            _ => None,
        })
        .expect("test needs a private LAN interface")
}

/// Pick an unused port below the OS ephemeral range so another concurrent test
/// socket cannot steal it before the child process binds `--cluster-listen`.
fn free_port(ip: IpAddr) -> u16 {
    (10_000..30_000)
        .find(|&port| {
            let addr = SocketAddr::new(ip, port);
            std::net::TcpListener::bind(addr).is_ok() && UdpSocket::bind(addr).is_ok()
        })
        .expect("no free port below ephemeral range")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_sigterm_exits_immediately_in_control_mode() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();

    let lan_ip = find_private_ipv4();
    let dir = tempfile::tempdir().unwrap();
    let (ca_path, cert_path, key_path) = generate_certs(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let jwt = tenant_jwt(&signing);

    // Build a minimal local panel CA and control server.
    let mut mesh_params = CertificateParams::new(Vec::new()).unwrap();
    mesh_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mesh_key = KeyPair::generate().unwrap();
    let mesh_ca_pem = mesh_params.self_signed(&mesh_key).unwrap().pem();
    let mesh_issuer = std::sync::Arc::new(Issuer::new(mesh_params, mesh_key));

    let snapshot = json!({
        "id": "sigtest",
        "mesh_ca": mesh_ca_pem,
        "auth_keys": [signing.verifying().unwrap().to_jwk()],
        "kixel": false,
        "upstreams": [],
        "peers": [],
        "revoked_certs": []
    });
    let (_tx, rx) = watch::channel(snapshot);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = "/v1/projects/project/sites/site/nodes/sigtest";
    let control_url = format!("http://{}{base}", listener.local_addr().unwrap());
    let mesh_ca_for_csr = mesh_ca_pem.clone();
    let app = Router::new()
        .route(
            &format!("{base}/csr"),
            post(move |Json(body): Json<Value>| {
                let issuer = mesh_issuer.clone();
                let mesh_ca = mesh_ca_for_csr.clone();
                async move {
                    let mut csr =
                        CertificateSigningRequestParams::from_pem(body["csrPem"].as_str().unwrap())
                            .unwrap();
                    let expires = time::OffsetDateTime::now_utc() + Duration::from_secs(3600);
                    csr.params.not_after = expires;
                    csr.params.extended_key_usages = vec![
                        ExtendedKeyUsagePurpose::ClientAuth,
                        ExtendedKeyUsagePurpose::ServerAuth,
                    ];
                    csr.params.subject_alt_names = vec![SanType::IpAddress(lan_ip)];
                    let cert = csr.signed_by(&issuer).unwrap().pem();
                    let fingerprint = moq_tokio::tls::Certificates::from_pem(cert.as_bytes())
                        .unwrap()
                        .fingerprints()[0]
                        .clone();
                    Json(json!({
                        "certPem": cert,
                        "meshCaPem": mesh_ca,
                        "fingerprint": fingerprint,
                        "expiresAt": expires.format(&time::format_description::well_known::Rfc3339).unwrap(),
                    }))
                }
            }),
        )
        .route(
            &format!("{base}/stream"),
            get(move || {
                let rx = rx.clone();
                async move {
                    let initial = rx.borrow().to_string();
                    let stream = futures_util::stream::once(async move {
                        Ok::<_, Infallible>(Event::default().event("snapshot").data(initial))
                    })
                    .chain(futures_util::stream::pending());
                    Sse::new(stream)
                }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let token_path = dir.path().join("control.token");
    std::fs::write(&token_path, "signal-test-token\n").unwrap();
    let config_path = dir.path().join("control.toml");
    std::fs::write(
        &config_path,
        format!(
            "drain_timeout = '1m'\n[listen]\nbind = '127.0.0.1:0'\n[listen.tls]\ncert = [{:?}]\nkey = [{:?}]\n[log]\nlevel = 'info'\n",
            cert_path.display(),
            key_path.display(),
        ),
    )
    .unwrap();
    let cluster_bind = SocketAddr::new(lan_ip, free_port(lan_ip));
    let state_home = dir.path().join("state");

    let mut child = Command::new(env!("CARGO_BIN_EXE_kixel"))
        .env("NO_COLOR", "1")
        .env("XDG_STATE_HOME", &state_home)
        .arg("--control")
        .arg(&control_url)
        .arg("--control-token-file")
        .arg(&token_path)
        .arg("--cluster-listen")
        .arg(cluster_bind.to_string())
        .arg("--config")
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn control-mode kixel binary");
    let stderr = child.stderr.take().unwrap();
    let public = wait_listening_port(stderr).await;

    exercise_second_sigterm(child, public, &ca_path, &jwt).await;
    server.abort();
}
