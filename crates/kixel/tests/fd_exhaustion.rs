//! Real-node descriptor exhaustion survival test under a tight `RLIMIT_NOFILE`.
//!
//! Runs the real `kixel` binary in a child process with a tight per-process
//! `RLIMIT_NOFILE` (never mutating the shared test runner process), saturates
//! both `--expose` and `--dial` mappings, and verifies:
//! 1. Excess `--expose` tunnels are refused with `RefuseCode::NO_CAPACITY`.
//! 2. Local `--dial` listeners pause accepting without dropping/resetting
//!    clients or starving reserved FDs.
//! 3. Control plane `snapshot.json` writes and the public MoQ relay continue
//!    working normally throughout saturation.
//! 4. Releasing an `--expose` worker immediately wakes a parked `--dial`
//!    listener so a queued client proceeds without error.

#![cfg(unix)]

use std::{
    convert::Infallible,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    http::HeaderMap,
    response::{Sse, sse::Event},
    routing::{get, post},
};
use base64::Engine;
use kixel_net::{
    Path as KixelPath, stream,
    transport::poll::{RecvStream as _, SendStream as _},
};
use moq_auth::{Algorithm, Claims, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    time::timeout,
};

const CONTROL_TOKEN: &str = "fd-exhaustion-test-token";
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Tight `RLIMIT_NOFILE` applied to the child `kixel` process only.
/// On Linux we run 24 dedicated QUIC workers (~72 FDs for worker sockets +
/// epoll/eventfd on top of baseline runtime/control FDs, exceeding the flat
/// 64-FD reserve) so `spawn_proxies` must account for live open
/// descriptors to prevent EMFILE under saturation.
#[cfg(target_os = "linux")]
const CHILD_NOFILE: usize = 256;
#[cfg(target_os = "linux")]
const CHILD_RUNTIME_CONFIG: &str = "[runtime]\nworkers = 24\n";

// On macOS the shared runtime and certificate watchers already hold 51
// descriptors (27 directories and 12 kqueues on the arm64 test host).
// Leave the 64-FD reserve, listener and accept race, and 11 worker sockets
// so we can fill the budget with both protocols before testing refusal.
#[cfg(target_os = "macos")]
const CHILD_NOFILE: usize = 128;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const CHILD_NOFILE: usize = 112;
#[cfg(not(target_os = "linux"))]
const CHILD_RUNTIME_CONFIG: &str = "[runtime]\nworkers = \"shared\"\n";

const DIAL_SATURATION_COUNT: usize = 4;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_ipv4() -> IpAddr {
    if_addrs::get_if_addrs()
        .expect("enumerate interfaces")
        .into_iter()
        .map(|iface| iface.ip())
        .find(|ip| match ip {
            IpAddr::V4(v4) => v4.is_private() || matches!(v4.octets(), [100, 64..=127, _, _]),
            IpAddr::V6(_) => false,
        })
        .expect("host needs a private IPv4 interface for --control")
}

fn free_tcp_port(ip: IpAddr) -> u16 {
    let listener = std::net::TcpListener::bind(SocketAddr::new(ip, 0)).expect("probe tcp port");
    listener.local_addr().unwrap().port()
}

fn free_udp_port(ip: IpAddr) -> u16 {
    let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).expect("probe udp port");
    socket.local_addr().unwrap().port()
}

fn fingerprint(pem: &str) -> String {
    moq_tokio::tls::Certificates::from_pem(pem.as_bytes())
        .expect("parse cert pem")
        .fingerprints()[0]
        .clone()
}

fn state_dir_for(xdg_state: &std::path::Path, url: &str) -> PathBuf {
    let sha = moq_crypto::provider::Sha256::new(&moq_tokio::crypto::provider()).expect("sha256");
    let name = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha.hash(url.as_bytes()));
    xdg_state.join("kixel").join(name)
}

#[test]
fn zero_proxy_headroom_fails_before_binding_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    fs::write(
        &config,
        r#"
        [runtime]
        workers = "shared"
        [listen.tls]
        generate = ["localhost"]
    "#,
    )
    .unwrap();
    // A busy port makes an accidental attempt to bind fail deterministically.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let output = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -Sn 68 && ulimit -Hn 68 && exec "$@""#,
            "_",
            env!("CARGO_BIN_EXE_kixel"),
            "--config",
            config.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--dial",
            &format!("{}=svc/dial", busy.local_addr().unwrap()),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("RLIMIT_NOFILE=68") && error.contains("need at least"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_survives_tight_nofile_saturation_for_expose_dial_control_and_relay() {
    saturate(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_expose_shares_tight_nofile_headroom_with_tcp_control_and_relay() {
    saturate(true).await;
}

async fn saturate(udp: bool) {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();

    let dir = tempfile::tempdir().expect("tempdir");
    let lan_ip = private_ipv4();
    let child_cluster_port = free_udp_port(lan_ip);
    let child_public_port = free_udp_port(lan_ip);
    let child_dial_port = free_tcp_port(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let child_dial_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), child_dial_port);

    // 1. Mesh CA + leaf certs (peer cert + public cert on the same LAN IP for issue #68).
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = Arc::new(Issuer::new(ca_params, ca_key));
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &ca_pem).unwrap();

    let peer_expires = OffsetDateTime::now_utc() + Duration::from_hours(1);
    let peer_expires_secs = peer_expires.unix_timestamp() as u64;
    let issue_ip_cert = |name: &str, ip: IpAddr| -> (String, String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![ip.to_string()]).unwrap();
        params.not_after = peer_expires;
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert_pem = params.signed_by(&key, &issuer).unwrap().pem();
        let key_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", key.serialized_der()));
        let fp = fingerprint(&cert_pem);
        (cert_pem, key_pem, fp)
    };

    let (public_cert_pem, public_key_pem, _) = issue_ip_cert("child-public", lan_ip);
    let public_cert_path = dir.path().join("public.pem");
    let public_key_path = dir.path().join("public.key");
    fs::write(&public_cert_path, &public_cert_pem).unwrap();
    fs::write(&public_key_path, &public_key_pem).unwrap();

    let (peer_cert_pem, peer_key_pem, peer_fp) = issue_ip_cert("parent-peer", lan_ip);
    let peer_cert_path = dir.path().join("peer.pem");
    let peer_key_path = dir.path().join("peer.key");
    fs::write(&peer_cert_path, &peer_cert_pem).unwrap();
    fs::write(&peer_key_path, &peer_key_pem).unwrap();

    // Tenant auth key so we can prove the child's public MoQ relay stays healthy during saturation.
    let signing = SigningKey::generate(Algorithm::EdDSA, None).unwrap();
    let verifying_jwk = signing.verifying().unwrap().to_jwk();

    // 2. Local TCP target that accepts exposed connections and echoes bytes until EOF.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let udp_target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // 3. Minimal mock control panel serving `/csr` and SSE `/stream`.
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = "/v1/projects/project/sites/site/nodes/tight";
    let panel_url = format!("http://{}{base}", panel_listener.local_addr().unwrap());

    let peer_placeholder_port = free_udp_port(lan_ip);
    let snapshot_v1 = json!({
        "id": "tight",
        "mesh_ca": ca_pem,
        "auth_keys": [verifying_jwk],
        "kixel": true,
        "upstreams": [],
        "peers": [{
            "id": "parent-peer",
            "url": format!("https://{lan_ip}:{peer_placeholder_port}"),
            "root": "",
            "cert_hashes": [{"hash": peer_fp, "expires": peer_expires_secs}],
            "dial": ["svc/expose"],
            "accept": ["svc/dial"],
        }],
        "revoked_certs": [],
    });
    let (events_tx, events_rx) = watch::channel(snapshot_v1.clone());
    let (enrolled_tx, mut enrolled_rx) = mpsc::unbounded_channel::<String>();

    let ca_pem_for_csr = ca_pem.clone();
    let issuer_for_csr = issuer.clone();
    let app = Router::new()
        .route(
            &format!("{base}/csr"),
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let ca_pem = ca_pem_for_csr.clone();
                let issuer = issuer_for_csr.clone();
                let enrolled_tx = enrolled_tx.clone();
                async move {
                    assert_eq!(headers["authorization"], format!("Bearer {CONTROL_TOKEN}"));
                    let mut csr =
                        CertificateSigningRequestParams::from_pem(body["csrPem"].as_str().unwrap())
                            .unwrap();
                    let expires = OffsetDateTime::now_utc() + Duration::from_hours(1);
                    csr.params.not_after = expires;
                    csr.params
                        .distinguished_name
                        .push(DnType::CommonName, "tight");
                    csr.params.extended_key_usages = vec![
                        ExtendedKeyUsagePurpose::ClientAuth,
                        ExtendedKeyUsagePurpose::ServerAuth,
                    ];
                    assert_eq!(csr.params.subject_alt_names, [SanType::IpAddress(lan_ip)]);
                    let cert_pem = csr.signed_by(&issuer).unwrap().pem();
                    let fp = fingerprint(&cert_pem);
                    let _ = enrolled_tx.send(fp.clone());
                    Json(json!({
                        "certPem": cert_pem,
                        "meshCaPem": ca_pem,
                        "fingerprint": fp,
                        "expiresAt": expires.format(&time::format_description::well_known::Rfc3339).unwrap(),
                    }))
                }
            }),
        )
        .route(
            &format!("{base}/stream"),
            get(move |headers: HeaderMap| {
                let rx = events_rx.clone();
                async move {
                    assert_eq!(headers["authorization"], format!("Bearer {CONTROL_TOKEN}"));
                    Ok::<_, Infallible>(Sse::new(futures_util::stream::unfold(
                        (true, rx),
                        |(first, mut rx)| async move {
                            if !first {
                                rx.changed().await.ok()?;
                            }
                            let data = serde_json::to_string(&*rx.borrow_and_update()).unwrap();
                            Some((
                                Ok::<Event, Infallible>(
                                    Event::default().event("snapshot").data(data),
                                ),
                                (false, rx),
                            ))
                        },
                    )))
                }
            }),
        );
    let _panel_task = tokio::spawn(async move {
        axum::serve(panel_listener, app).await.unwrap();
    });

    // 4. Spawn the real `kixel` binary in a child process with tight `RLIMIT_NOFILE`.
    // On Linux, 24 QUIC workers open ~72 descriptors before proxies start,
    // exercising live open-FD accounting in `spawn_proxies`.
    let xdg_state = dir.path().join("state");
    fs::create_dir_all(&xdg_state).unwrap();
    let snapshot_path = state_dir_for(&xdg_state, &panel_url).join("snapshot.json");
    let config_path = dir.path().join("node.toml");
    fs::write(&config_path, CHILD_RUNTIME_CONFIG).unwrap();

    let child = Command::new("sh")
        .args([
            "-c",
            "ulimit -Sn \"$1\" && ulimit -Hn \"$1\" && shift && exec \"$@\"",
            "_",
            &CHILD_NOFILE.to_string(),
            env!("CARGO_BIN_EXE_kixel"),
            "--config",
            config_path.to_str().unwrap(),
            "--control",
            &panel_url,
            "--cluster-listen",
            &format!("{lan_ip}:{child_cluster_port}"),
            "--listen",
            &format!("{lan_ip}:{child_public_port}"),
            "--listen-cert",
            public_cert_path.to_str().unwrap(),
            "--listen-key",
            public_key_path.to_str().unwrap(),
            "--expose",
            &format!("svc/expose={target_addr}"),
            "--expose",
            &format!("svc/expose=udp://{}", udp_target.local_addr().unwrap()),
            "--dial",
            &format!("{child_dial_addr}=svc/dial"),
        ])
        .env("XDG_STATE_HOME", &xdg_state)
        .env("KIXEL_CONTROL_TOKEN", CONTROL_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kixel child under tight RLIMIT_NOFILE");
    let mut child = ChildGuard(child);

    let _child_fp = match timeout(TEST_TIMEOUT, enrolled_rx.recv()).await {
        Ok(Some(fp)) => fp,
        other => {
            let status = child.0.try_wait().ok().flatten();
            let _ = child.0.kill();
            let _ = child.0.wait();
            let mut stderr = String::new();
            if let Some(mut pipe) = child.0.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
            }
            panic!("child enroll failed ({other:?}, status={status:?}):\n{stderr}");
        }
    };

    // 5. Start a real peer relay on the SAME `lan_ip` (never mixing 127.0.0.1 and LAN IP).
    let mut peer_cfg = moq_relay::Config::default();
    peer_cfg.listen.config.bind = Some(moq_tokio::listen::Bind::Addr(SocketAddr::new(lan_ip, 0)));
    peer_cfg.listen.config.tls.cert = vec![peer_cert_path.clone()];
    peer_cfg.listen.config.tls.key = vec![peer_key_path.clone()];
    peer_cfg.connect.tls.root = vec![ca_path.clone()];
    peer_cfg.connect.tls.system_roots = Some(false);
    peer_cfg.connect.tls.cert = Some(peer_cert_path.clone());
    peer_cfg.connect.tls.key = Some(peer_key_path.clone());
    peer_cfg.cluster.connect.push(
        moq_relay::cluster::Peer::new(format!("moql://{lan_ip}:{child_cluster_port}/"))
            .with_dial("svc/dial".parse::<moq_net::Prefix>().unwrap())
            .with_accept("svc/expose".parse::<moq_net::Prefix>().unwrap()),
    );
    peer_cfg.auth.public = vec![moq_net::Prefix::all()];
    peer_cfg.kixel.enabled = Some(true);
    let peer_relay = moq_relay::Relay::load(peer_cfg)
        .await
        .expect("load peer relay");
    let peer_ready = peer_relay.ready();
    let peer_tunnels = peer_relay.cluster().kixel().unwrap().tunnels();
    let peer_flows = peer_relay.cluster().kixel().unwrap().flows();
    let mut peer_peers = peer_relay.cluster().peers();
    let peer_shutdown = peer_relay.shutdown_trigger().clone();
    let peer_dial_acceptor = peer_tunnels
        .accept(stream::Claim::new(KixelPath::new("svc/dial").unwrap()))
        .expect("claim svc/dial on parent peer");
    let peer_task = tokio::spawn(peer_relay.run());
    peer_ready.wait().await.expect("peer relay ready");

    // Wait for mTLS QUIC peer link to connect.
    if timeout(TEST_TIMEOUT, async {
        loop {
            let snap = kio::wait(|w| peer_peers.poll_changed(w)).await.unwrap();
            if snap.peers.iter().any(|p| !p.connections.is_empty()) {
                break;
            }
        }
    })
    .await
    .is_err()
    {
        let status = child.0.try_wait().ok().flatten();
        let _ = child.0.kill();
        let _ = child.0.wait();
        let mut stderr = String::new();
        if let Some(mut pipe) = child.0.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
        }
        panic!("peer mTLS connection timeout (status={status:?}):\n{stderr}");
    }

    // Wait until child's `svc/expose` claim propagates to parent peer; keep this
    // first connection as `held_expose[0]` so there is no teardown race.
    let mut held_expose = Vec::new();
    let first_expose = timeout(TEST_TIMEOUT, async {
        loop {
            let dial =
                stream::Dial::new(KixelPath::new("svc/expose").unwrap()).with_protocol("tcp");
            match peer_tunnels.dial(dial, None).await {
                Ok(mut dialed) => match dialed.answer.accepted().await {
                    Ok(recv) => break (dialed.send, recv),
                    Err(stream::Error::Refused(stream::RefuseCode::UNROUTABLE)) => {
                        tokio::task::yield_now().await;
                    }
                    Err(err) => panic!("unexpected probe refusal: {err}"),
                },
                Err(stream::Error::Refused(stream::RefuseCode::UNROUTABLE)) => {
                    tokio::task::yield_now().await;
                }
                Err(err) => panic!("unexpected probe dial error: {err}"),
            }
        }
    })
    .await
    .expect("expose route timeout");
    let first_target = timeout(TEST_TIMEOUT, target_listener.accept())
        .await
        .expect("probe target accept timeout")
        .unwrap()
        .0;
    held_expose.push((first_expose.0, first_expose.1, first_target));

    // Wait until child's `--dial` listener is bound and reaches `svc/dial`;
    // keep this first connection as `held_dial[0]` so there is no teardown race.
    let mut held_dial = Vec::with_capacity(DIAL_SATURATION_COUNT);
    let first_client = timeout(TEST_TIMEOUT, async {
        loop {
            match TcpStream::connect(child_dial_addr).await {
                Ok(s) => break s,
                Err(_) => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("dial listener ready timeout");
    let first_incoming = timeout(TEST_TIMEOUT, peer_dial_acceptor.accept())
        .await
        .expect("probe dial accept timeout");
    held_dial.push((first_client, first_incoming.accept()));

    for _ in 1..DIAL_SATURATION_COUNT {
        let client = timeout(TEST_TIMEOUT, TcpStream::connect(child_dial_addr))
            .await
            .expect("held dial connect timeout")
            .expect("held dial connect");
        let incoming = timeout(TEST_TIMEOUT, peer_dial_acceptor.accept())
            .await
            .expect("held dial tunnel timeout");
        held_dial.push((client, incoming.accept()));
    }

    // Fill the remaining shared FD headroom via `--expose` until the first
    // `RefuseCode::NO_CAPACITY`. With live open-FD accounting, saturation MUST
    // trigger well before `CHILD_NOFILE - 64` (preserving >=64 free FDs even
    // with 24 dedicated QUIC workers on Linux).
    let max_expected_total = CHILD_NOFILE - 64;
    let mut hit_no_capacity = false;
    let mut held_udp = Vec::new();
    let dial_udp = || async {
        let dial = stream::Dial::new(KixelPath::new("svc/expose").unwrap()).with_protocol("udp");
        let mut dialing = peer_flows.dial(dial, None).await?;
        kio::wait(|w| dialing.poll_accepted(w)).await
    };
    while held_dial.len() + held_expose.len() + held_udp.len() <= max_expected_total {
        if udp {
            match timeout(TEST_TIMEOUT, dial_udp())
                .await
                .expect("UDP expose timeout")
            {
                Ok(flow) => held_udp.push(flow),
                Err(stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)) => {
                    hit_no_capacity = true;
                    break;
                }
                Err(err) => panic!("unexpected UDP expose error during saturation: {err}"),
            }
            continue;
        }
        let dial = stream::Dial::new(KixelPath::new("svc/expose").unwrap()).with_protocol("tcp");
        let mut dialed = timeout(TEST_TIMEOUT, peer_tunnels.dial(dial, None))
            .await
            .expect("saturation expose dial timeout")
            .expect("saturation expose dial");
        match timeout(TEST_TIMEOUT, dialed.answer.accepted())
            .await
            .expect("saturation expose answer timeout")
        {
            Ok(recv) => {
                let (backend, _) = timeout(TEST_TIMEOUT, target_listener.accept())
                    .await
                    .expect("saturation target accept timeout")
                    .expect("saturation target accept");
                held_expose.push((dialed.send, recv, backend));
            }
            Err(stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)) => {
                hit_no_capacity = true;
                break;
            }
            Err(err) => panic!("unexpected expose error during saturation: {err}"),
        }
    }
    assert!(
        hit_no_capacity,
        "shared FD headroom did not refuse with NO_CAPACITY before reserving 64 FDs (held dial={}, expose={})",
        held_dial.len(),
        held_expose.len()
    );
    #[cfg(target_os = "linux")]
    assert!(
        held_dial.len() + held_expose.len() + held_udp.len() < CHILD_NOFILE - 120,
        "live open-FD accounting must reserve space for the 24 QUIC workers (held dial={}, expose={})",
        held_dial.len(),
        held_expose.len()
    );

    if udp {
        let live = held_udp.first().expect("opened UDP target");
        live.send(b"live".to_vec()).unwrap();
        let mut buf = [0; 8];
        let n = timeout(TEST_TIMEOUT, udp_target.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"live");
        assert_eq!(
            timeout(TEST_TIMEOUT, dial_udp())
                .await
                .unwrap()
                .unwrap_err(),
            stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
        );
    }

    // 6. Saturate `--expose` far beyond headroom:
    //    every excess tunnel MUST be refused with `NO_CAPACITY`.
    for i in 0..24 {
        let dial = stream::Dial::new(KixelPath::new("svc/expose").unwrap()).with_protocol("tcp");
        let mut dialed = timeout(TEST_TIMEOUT, peer_tunnels.dial(dial, None))
            .await
            .expect("excess expose dial timeout")
            .expect("excess expose dial");
        let err = timeout(TEST_TIMEOUT, dialed.answer.accepted())
            .await
            .expect("excess expose answer timeout")
            .expect_err(&format!("excess expose tunnel #{i} must be refused"));
        assert_eq!(
            err,
            stream::Error::Refused(stream::RefuseCode::NO_CAPACITY),
            "excess expose tunnel #{i} must fail with NO_CAPACITY"
        );
    }

    // 7. Saturate `--dial` while headroom is full: local connects sit in the listen backlog
    //    without opening tunnels, resetting clients, or consuming reserved FDs.
    let mut queued_dial_clients = Vec::new();
    for i in 0..4 {
        let mut client = timeout(TEST_TIMEOUT, TcpStream::connect(child_dial_addr))
            .await
            .expect("queued dial connect timeout")
            .expect("queued dial connect");
        if i == 0 {
            client.write_all(b"queued-ok").await.unwrap();
            client.shutdown().await.unwrap();
        }
        queued_dial_clients.push(client);
    }
    assert!(
        timeout(Duration::from_millis(200), peer_dial_acceptor.accept())
            .await
            .is_err(),
        "--dial must pause accepting while shared FD headroom is full"
    );

    // 8. Push Snapshot v2 through control SSE while BOTH `--expose` and `--dial` are saturated,
    //    and verify the child writes `snapshot.json` without EMFILE shutdown.
    let marker_revocation = "aa".repeat(32);
    let mut snapshot_v2 = snapshot_v1.clone();
    snapshot_v2["revoked_certs"] = json!([marker_revocation]);
    events_tx.send(snapshot_v2).unwrap();

    timeout(TEST_TIMEOUT, async {
        loop {
            if let Ok(bytes) = fs::read(&snapshot_path)
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                && val["revoked_certs"] == json!([marker_revocation])
            {
                break;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "kixel child exited during FD saturation"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("control snapshot.json v2 write failed under proxy FD saturation");

    // 9. Verify the public MoQ relay on the child node still accepts a new tenant session
    //    while both `--expose` and `--dial` are saturated!
    let claims = Claims::default()
        .with_root("pub")
        .with_publish(["".parse().unwrap()])
        .with_subscribe(["".parse().unwrap()])
        .with_expires(kio::clock::Wall::now() + Duration::from_mins(15));
    let jwt = signing.sign(&claims).unwrap().to_string();
    let mut client_cfg = moq_tokio::connect::Config::default();
    client_cfg.version = vec!["moq-lite-07".parse().unwrap()];
    client_cfg.tls.root = vec![ca_path.clone()];
    client_cfg.tls.system_roots = Some(false);
    client_cfg.bind = Some(SocketAddr::new(lan_ip, 0));
    let tenant = client_cfg
        .init(Default::default())
        .unwrap()
        .with_credentials(vec![jwt.parse().unwrap()])
        .with_reconnect(false);
    let relay_session = timeout(
        TEST_TIMEOUT,
        tenant.connect(
            format!("https://{lan_ip}:{child_public_port}/pub")
                .parse::<url::Url>()
                .unwrap(),
        ),
    )
    .await
    .expect("public relay connect timeout under FD saturation")
    .expect("public relay failed under proxy FD saturation");
    drop(relay_session);

    // 10. Release ONE held `--expose` worker and verify the parked `--dial` listener wakes
    //     immediately and delivers the queued client's payload intact.
    if udp {
        held_udp.pop().unwrap();
    } else {
        held_expose.pop();
    }
    let woken_incoming = timeout(TEST_TIMEOUT, peer_dial_acceptor.accept())
        .await
        .expect("parked --dial did not wake after --expose released a slot");
    let (mut woken_send, mut woken_recv) = woken_incoming.accept();
    let mut got = Vec::new();
    while let Some(chunk) = timeout(TEST_TIMEOUT, woken_recv.read_chunk(64))
        .await
        .expect("woken dial read timeout")
        .expect("woken dial read")
    {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"queued-ok");
    woken_send.finish().unwrap();

    assert!(
        child.0.try_wait().unwrap().is_none(),
        "kixel child exited unexpectedly"
    );

    drop((
        held_dial,
        held_expose,
        held_udp,
        queued_dial_clients,
        woken_send,
        woken_recv,
        peer_dial_acceptor,
    ));
    peer_shutdown.start();
    let _ = timeout(TEST_TIMEOUT, peer_task).await;
}
