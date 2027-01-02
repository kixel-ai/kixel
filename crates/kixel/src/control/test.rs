//! A wire-level panel fixture, real embedded nodes and real mTLS connections.
use super::*;
use axum::{
    Json, Router,
    http::HeaderMap,
    response::Sse,
    response::sse::Event,
    routing::{get, post},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType,
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{Instant, timeout},
};

mod core;
mod reports;
mod roam;

const TOKEN: &str = "only-for-control";
const WAIT: Duration = crate::proxy::PROXY_DIAL_TIMEOUT;

fn fingerprint(pem: &str) -> String {
    moq_tokio::tls::Certificates::from_pem(pem.as_bytes())
        .unwrap()
        .fingerprints()[0]
        .clone()
}

// A public default route does not preclude a usable private interface.
fn address() -> SocketAddr {
    let ip = lan::interfaces()
        .unwrap()
        .into_iter()
        .find(|ip| ip.is_ipv4() && identity::private(*ip))
        .expect("test needs a private LAN interface");
    unused(ip)
}

// An address whose port the node can bind later, or a test again after the node
// has released it. A port the kernel picked could go to any other socket in
// between, so these come from below the ranges kernels pick from (32768 up on
// Linux, 49152 up on macOS). Test runs side by side take them from different
// blocks: each process holds its block's first port until it exits.
fn unused(ip: IpAddr) -> SocketAddr {
    const BLOCK: u16 = 200;
    static PORTS: LazyLock<(UdpSocket, AtomicU16)> = LazyLock::new(|| {
        let guard = (10_000..30_000)
            .step_by(BLOCK.into())
            .find_map(|port| probe(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)))
            .expect("every block of test ports is taken");
        let first = guard.local_addr().unwrap().port();
        (guard, AtomicU16::new(first + 1))
    });
    let (guard, next) = &*PORTS;
    let end = guard.local_addr().unwrap().port() + BLOCK;
    loop {
        let addr = SocketAddr::new(ip, next.fetch_add(1, Ordering::Relaxed));
        assert!(addr.port() < end, "the block of test ports is used up");
        if probe(addr).is_some() {
            return addr;
        }
    }
}

// Binds the address, unless something else holds its port.
fn probe(addr: SocketAddr) -> Option<UdpSocket> {
    let bound = std::net::TcpListener::bind(addr).and_then(|_| UdpSocket::bind(addr));
    match bound {
        Ok(socket) => Some(socket),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(error) => panic!("probe {addr}: {error}"),
    }
}

struct Mesh {
    root: String,
    signer: Issuer<'static, KeyPair>,
    intermediate: String,
}

impl Mesh {
    fn new() -> Arc<Self> {
        moq_tokio::crypto::install_default();
        kio::clock::host_time();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, "root");
        let key = KeyPair::generate().unwrap();
        let root = params.self_signed(&key).unwrap().pem();
        let ca = Issuer::new(params.clone(), key);
        params.distinguished_name.push(DnType::CommonName, "issuer");
        let key = KeyPair::generate().unwrap();
        let intermediate = params.signed_by(&key, &ca).unwrap().pem();
        Arc::new(Self {
            root,
            signer: Issuer::new(params, key),
            intermediate,
        })
    }

    fn direct() -> Arc<Self> {
        moq_tokio::crypto::install_default();
        kio::clock::host_time();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let root = params.self_signed(&key).unwrap().pem();
        Arc::new(Self {
            root,
            signer: Issuer::new(params, key),
            intermediate: String::new(),
        })
    }

    fn sign(&self, mut request: CertificateSigningRequestParams, short: bool) -> Value {
        let expires =
            OffsetDateTime::now_utc() + if short { WAIT } else { Duration::from_hours(1) };
        request.params.not_after = expires;
        request
            .params
            .distinguished_name
            .push(DnType::CommonName, "node");
        request.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = request.signed_by(&self.signer).unwrap().pem();
        json!({"certPem":format!("{cert}{}",self.intermediate),"meshCaPem":self.root,
            "fingerprint":fingerprint(&cert),"expiresAt":expires.format(&time::format_description::well_known::Rfc3339).unwrap()})
    }
}

pub(super) struct Observed {
    pub(super) cluster: moq_relay::cluster::Cluster,
    pub(super) trigger: moq_relay::shutdown::Trigger,
    pub(super) shutdown: moq_relay::shutdown::Observer,
    pub(super) public: SocketAddr,
    pub(super) bound: Vec<SocketAddr>,
}

// Script replies before the request, independent of the time it takes to
// exercise the proxy between attempts. The final status persists.
#[derive(Clone, Default)]
struct Replies(Arc<std::sync::Mutex<std::collections::VecDeque<u16>>>);

impl Replies {
    fn set<const N: usize>(&self, codes: [u16; N]) {
        *self.0.lock().unwrap() = codes.into();
    }

    fn next(&self) -> axum::http::StatusCode {
        let mut codes = self.0.lock().unwrap();
        let code = codes.front().copied().unwrap_or(200);
        if codes.len() > 1 {
            codes.pop_front();
        }
        axum::http::StatusCode::from_u16(code).unwrap()
    }
}

struct Panel {
    dir: tempfile::TempDir,
    addr: SocketAddr,
    bind: SocketAddr,
    expected_ip: watch::Sender<IpAddr>,
    detector: Arc<dyn lan::Detector>,
    url: String,
    server: JoinHandle<()>,
    snapshot: Value,
    events: watch::Sender<Value>,
    issued: mpsc::UnboundedReceiver<Value>,
    attempts: mpsc::UnboundedReceiver<Instant>,
    streams: mpsc::UnboundedReceiver<Instant>,
    refusals: mpsc::UnboundedReceiver<(u16, Instant)>,
    stream_status: Replies,
    corrupt_csr: Arc<AtomicBool>,
    authority: watch::Sender<Arc<Mesh>>,
    status: Replies,
}

fn bearer(headers: &HeaderMap) {
    assert_eq!(headers["authorization"], format!("Bearer {TOKEN}"));
}

impl Panel {
    async fn new(mesh: Arc<Mesh>, id: &str, short: bool) -> Self {
        let addr = address();
        let (expected_ip, advertised) = watch::channel(addr.ip());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("/v1/projects/project/sites/site/nodes/{id}");
        let url = format!("http://{}{base}", listener.local_addr().unwrap());
        let snapshot = json!({"id":id, "mesh_ca":mesh.root, "auth_keys":[], "kixel":true,
            "upstreams":[], "peers":[], "revoked_certs":[]});
        let (events, rx) = watch::channel(snapshot.clone());
        let (tx, issued) = mpsc::unbounded_channel();
        let (enroll, attempts) = mpsc::unbounded_channel();
        let (requests, streams) = mpsc::unbounded_channel();
        let (csr_failed, refusals) = mpsc::unbounded_channel();
        let stream_failed = csr_failed.clone();
        let stream_status = Replies::default();
        let stream_response = stream_status.clone();
        let corrupt_csr = Arc::new(AtomicBool::new(false));
        let corrupt = corrupt_csr.clone();
        let first = Arc::new(AtomicBool::new(short));
        let (authority, signer) = watch::channel(mesh);
        let status = Replies::default();
        let response_status = status.clone();
        let app = Router::new()
            .route(
                &format!("{base}/csr"),
                post(
                    move |headers: HeaderMap, Json(body): Json<Value>| async move {
                        if headers["authorization"] != format!("Bearer {TOKEN}") {
                            return Err((
                                axum::http::StatusCode::UNAUTHORIZED,
                                [("location", "/unused")],
                            ));
                        }
                        let status = response_status.next();
                        let _ = enroll.send(Instant::now());
                        if !status.is_success() {
                            let _ = csr_failed.send((status.as_u16(), Instant::now()));
                            return Err((status, [("location", "/unused")]));
                        }
                        assert_eq!(body.as_object().unwrap().len(), 3);
                        let expected = *advertised.borrow();
                        assert_eq!(body["advertisedIp"], expected.to_string());
                        assert_eq!(body["listenPort"], addr.port());
                        assert!(!body.to_string().contains("PRIVATE KEY"));
                        let csr = CertificateSigningRequestParams::from_pem(
                            body["csrPem"].as_str().unwrap(),
                        )
                        .unwrap();
                        assert_eq!(csr.params.subject_alt_names, [SanType::IpAddress(expected)]);
                        let mut response = signer
                            .borrow()
                            .sign(csr, first.swap(false, Ordering::SeqCst));
                        if corrupt.load(Ordering::SeqCst) {
                            response["fingerprint"] = json!("00".repeat(32));
                        }
                        tx.send(response.clone()).unwrap();
                        Ok(Json(response))
                    },
                ),
            )
            .route(
                &format!("{base}/stream"),
                get(move |headers: HeaderMap| async move {
                    bearer(&headers);
                    assert_eq!(headers["accept"], "text/event-stream");
                    let status = stream_response.next();
                    if !status.is_success() {
                        let _ = stream_failed.send((status.as_u16(), Instant::now()));
                        return Err((status, [("location", "/unused")]));
                    }
                    Ok(Sse::new(futures_util::stream::unfold(
                        (Some(requests), rx),
                        |(first, mut rx)| async move {
                            if first.is_none() {
                                rx.changed().await.ok()?;
                            }
                            let data = match &*rx.borrow_and_update() {
                                Value::String(raw) => raw.clone(),
                                value => value.to_string(),
                            };
                            if let Some(requests) = first {
                                let _ = requests.send(Instant::now());
                            }
                            let event = Event::default()
                                .comment("keepalive")
                                .event("snapshot")
                                .data(data);
                            Some((Ok::<_, Infallible>(event), (None, rx)))
                        },
                    )))
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("control.token"), format!("{TOKEN}\n")).unwrap();
        fs::write(
            dir.path().join("node.toml"),
            "[listen]\nbind='127.0.0.1:0'\n[listen.tls]\ngenerate=['localhost']\n",
        )
        .unwrap();
        Self {
            dir,
            addr,
            bind: addr,
            expected_ip,
            detector: Arc::new(lan::System),
            url,
            server,
            snapshot,
            events,
            issued,
            attempts,
            streams,
            refusals,
            stream_status,
            corrupt_csr,
            authority,
            status,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        let state = self.dir.path().join("state");
        if name == "identity.json" {
            return state.join(
                identity::identity_name(&fs::read(state.join("leaf.pem")).unwrap()).unwrap(),
            );
        }
        state.join(name)
    }

    fn launch(
        &self,
        extra: &[&str],
    ) -> (JoinHandle<Result<()>>, mpsc::UnboundedReceiver<Observed>) {
        let mut args = vec![
            "--control".into(),
            self.url.clone().into(),
            "--control-token-file".into(),
            self.dir.path().join("control.token").into_os_string(),
            "--config".into(),
            self.dir.path().join("node.toml").into_os_string(),
            "--cluster-listen".into(),
            self.bind.to_string().into(),
        ];
        args.extend(extra.iter().map(std::ffi::OsString::from));
        let cli = crate::test::parse(args);
        let mut control = Control::new(
            cli.control.as_ref().unwrap(),
            cli.control_token_file.as_deref(),
        )
        .unwrap();
        control.dir = self.path("");
        control.detector = self.detector.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        control.api.observed = Some(tx);
        let config = crate::test::resolve(cli);
        (tokio::task::spawn_local(control.run(config)), rx)
    }

    /// Let the relay drain for longer than any test waits.
    fn slow_drain(&self) {
        let path = self.dir.path().join("node.toml");
        let config = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("drain_timeout = '1m'\n{config}")).unwrap();
    }

    async fn start(&self, extra: &[&str]) -> Node {
        self.events.send_replace(self.snapshot.clone());
        let (mut task, mut rx) = self.launch(extra);
        let live = observe(&mut task, &mut rx).await;
        Node { task, rx, live }
    }

    async fn certificate(&mut self) -> Value {
        let response = timeout(WAIT, self.issued.recv()).await.unwrap().unwrap();
        let expiry = OffsetDateTime::parse(
            response["expiresAt"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        json!({"hash":response["fingerprint"],"expires":expiry.unix_timestamp()})
    }

    async fn stream_started(&mut self) -> Instant {
        timeout(WAIT, self.streams.recv())
            .await
            .expect("no stream request")
            .unwrap()
    }

    async fn attempted(&mut self) -> Instant {
        timeout(WAIT, self.attempts.recv())
            .await
            .expect("no CSR request")
            .unwrap()
    }

    async fn installed(&self, cert: &Value) {
        // The panel records issuance before the node receives the CSR response.
        timeout(WAIT, async {
            while fingerprint(&fs::read_to_string(self.path("leaf.pem")).unwrap())
                != cert["hash"].as_str().unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("renewed identity was not installed");
    }

    async fn apply(&self, node: &mut Node) {
        self.events.send(self.snapshot.clone()).unwrap();
        node.live = observe(&mut node.task, &mut node.rx).await;
    }

    fn peer(&self, cert: &Value) -> Value {
        json!({"id":self.snapshot["id"],"url":format!("https://{}",self.addr),
              "cert_hashes":[cert],"root":"","dial":["tcp"],"accept":["tcp"]})
    }

    async fn connect(&self, addr: SocketAddr) -> moq_tokio::Result<moq_tokio::Connection> {
        let mut config = moq_tokio::connect::Config::default();
        config.tls.root = vec![self.path("ca.pem")];
        config.tls.cert = Some(self.path("leaf.pem"));
        config.tls.key = Some(self.path("key.pem"));
        let client = config.init(Default::default())?.with_reconnect(false);
        let url: url::Url = format!("https://{addr}/").parse().unwrap();
        timeout(WAIT, client.connect(url)).await.unwrap()
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn observe(
    task: &mut JoinHandle<Result<()>>,
    rx: &mut mpsc::UnboundedReceiver<Observed>,
) -> Observed {
    timeout(WAIT,async {
        tokio::select! {
            result = &mut *task => panic!("node stopped: {result:?}"),
            event = rx.recv() => match event { Some(event) => event, None => panic!("node stopped: {:?}",task.await) },
        }
    }).await.expect("snapshot not applied")
}

struct Node {
    task: JoinHandle<Result<()>>,
    rx: mpsc::UnboundedReceiver<Observed>,
    live: Observed,
}

impl Node {
    async fn stop(self) {
        self.live.trigger.start();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
    }

    async fn links(&self, count: usize) -> Vec<u64> {
        let mut peers = self.live.cluster.peers();
        timeout(WAIT, async {
            loop {
                let snapshot = peers.changed().await.unwrap();
                let sessions: Vec<_> = snapshot
                    .peers
                    .iter()
                    .flat_map(|peer| peer.connections.iter().map(|c| c.id))
                    .collect();
                if sessions.len() == count {
                    return sessions;
                }
            }
        })
        .await
        .expect("wrong number of live peer links")
    }
}

#[tokio::test]
async fn admission_rechecks_every_session_and_offline_boot_keeps_revocations() {
    tokio::task::LocalSet::new().run_until(admission()).await;
}

async fn admission() {
    let mesh = Mesh::new();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(mesh.clone(), "client", false).await;
    let client_node = client.start(&[]).await;
    let cert = client.certificate().await;
    server.snapshot["kixel"] = json!(false);
    let mut node = server.start(&[]).await;
    assert!(client.connect(server.addr).await.is_err());
    server.snapshot["peers"] = json!([client.peer(&cert)]);
    server.apply(&mut node).await;
    assert!(node.live.cluster.kixel().is_none());
    for hash in [cert["hash"].clone(), json!(fingerprint(&mesh.intermediate))] {
        let first = client.connect(server.addr).await.unwrap();
        let second = client.connect(server.addr).await.unwrap();
        server.snapshot["peers"][0]["dial"] = json!(["ignored"]);
        server.apply(&mut node).await;
        assert!(first.connected() && second.connected());
        server.snapshot["revoked_certs"] = json!([hash]);
        server.apply(&mut node).await;
        timeout(WAIT, async {
            let _ = tokio::join!(first.closed(), second.closed());
        })
        .await
        .expect("both leases revoked");
        assert!(client.connect(server.addr).await.is_err());
        node.stop().await;
        // Same checked cache with the control socket unavailable.
        server.server.abort();
        let _ = (&mut server.server).await;
        node = server.start(&[]).await;
        assert!(client.connect(server.addr).await.is_err());
        node.stop().await;
        server = Panel::new(mesh.clone(), "server", false).await;
        server.snapshot["kixel"] = json!(false);
        server.snapshot["peers"] = json!([client.peer(&cert)]);
        node = server.start(&[]).await;
    }
    client
        .connect(server.addr)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    node.stop().await;
    client_node.stop().await;
}

async fn echo(stream: &mut TcpStream) {
    timeout(WAIT, async {
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    })
    .await
    .expect("TCP tunnel stalled");
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rx, mut tx) = tcp.split();
                let _ = tokio::io::copy(&mut rx, &mut tx).await;
            });
        }
    });
    addr
}

async fn traffic(client: &Node, bind: SocketAddr) -> TcpStream {
    let tunnels = client.live.cluster.kixel().unwrap().tunnels();
    timeout(WAIT, async {
        loop {
            let request = kixel_net::stream::Dial::new(moq_net::Path::new("tcp").unwrap());
            match tunnels.dial(request, None).await {
                Ok(mut dialed) => {
                    dialed.answer.accepted().await.unwrap();
                    break;
                }
                Err(kixel_net::stream::Error::Refused(_)) => tokio::task::yield_now().await,
                Err(err) => panic!("unexpected tunnel failure {err}"),
            }
        }
    })
    .await
    .expect("TCP route not announced");
    let mut stream = TcpStream::connect(bind).await.unwrap();
    echo(&mut stream).await;
    stream
}

#[tokio::test]
async fn renewal_preserves_a_tcp_tunnel_past_both_leaf_expiries() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::Leaf))
        .await;
}

#[tokio::test]
async fn revoking_a_current_ca_closes_a_tunnel_on_an_expired_leaf() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::CurrentCa))
        .await;
}

#[tokio::test]
async fn retiring_a_ca_preserves_the_tunnel_until_revoked() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::RetiredCa))
        .await;
}

enum Revoke {
    Leaf,
    CurrentCa,
    RetiredCa,
}

async fn renewal(revoke: Revoke) {
    let mesh = Mesh::direct();
    let original = mesh.root.clone();
    let replacement = Mesh::direct();
    let mut server = Panel::new(mesh.clone(), "server", true).await;
    let mut client = Panel::new(mesh, "client", true).await;
    let mut serving = server
        .start(&["--expose", &format!("tcp={}", echo_server().await)])
        .await;
    let mut dialing = client.start(&["--dial", "127.0.0.1:0=tcp"]).await;
    let bind = dialing.live.bound[0];
    let old_server = server.certificate().await;
    let old_client = client.certificate().await;
    fs::copy(server.path("leaf.pem"), server.path("old.pem")).unwrap();
    // Keep this test to exactly one directed link.
    let unused = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
    let mut inbound = client.peer(&old_client);
    inbound["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
    server.snapshot["peers"] = json!([inbound]);
    server.apply(&mut serving).await;
    client.snapshot["peers"] = json!([server.peer(&old_server)]);
    client.apply(&mut dialing).await;
    let ids = dialing.links(1).await;
    let mut tcp = traffic(&dialing, bind).await;

    // Both peers rotate to a new signer while old handshakes are live.
    let roots = format!("{original}{}", replacement.root);
    server.snapshot["mesh_ca"] = json!(roots);
    client.snapshot["mesh_ca"] = json!(roots);
    server.authority.send_replace(replacement.clone());
    client.authority.send_replace(replacement.clone());
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    let new_server = server.certificate().await;
    let new_client = client.certificate().await;
    assert_ne!(new_server["hash"], old_server["hash"]);
    assert_ne!(new_client["hash"], old_client["hash"]);
    server.snapshot["peers"][0]["cert_hashes"] = json!([old_client, new_client]);
    client.snapshot["peers"][0]["cert_hashes"] = json!([old_server, new_server]);
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);

    // WebPKI checks whole seconds and accepts equality at notAfter.
    let end = old_client["expires"]
        .as_u64()
        .unwrap()
        .max(old_server["expires"].as_u64().unwrap());
    let after = std::time::UNIX_EPOCH + Duration::from_secs(end + 1);
    tokio::time::sleep(after.duration_since(std::time::SystemTime::now()).unwrap()).await;
    server.snapshot["peers"][0]["cert_hashes"] = json!([new_client]);
    client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);
    // Fresh handshakes use the reloaded listener and client identities.
    let fresh = client.connect(server.addr).await.unwrap();
    // A retired authority has no effect on an established connection.
    if matches!(revoke, Revoke::RetiredCa) {
        client.snapshot["mesh_ca"] = json!(replacement.root);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
    }
    client.snapshot["revoked_certs"] = json!(["aa".repeat(32)]);
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);
    let hash = match revoke {
        Revoke::Leaf => old_server["hash"].clone(),
        Revoke::CurrentCa | Revoke::RetiredCa => json!(fingerprint(&original)),
    };
    client.snapshot["revoked_certs"] = json!([hash]);
    client.apply(&mut dialing).await;
    let mut b = [0];
    assert!(
        !matches!(timeout(WAIT,tcp.read(&mut b)).await.expect("revoked tunnel stayed up"),Ok(n) if n > 0)
    );
    assert!(fresh.connected());
    fresh.close().await.unwrap();
    if matches!(revoke, Revoke::Leaf) {
        // Present a byte-for-byte copy of the old identity on a new listener.
        let expired = server.static_listener("old.pem", &new_client).await;
        let error = client
            .connect(expired.0)
            .await
            .expect_err("expired TLS accepted");
        assert!(
            format!("{error:?}").contains("certificate expired"),
            "{error:?}"
        );
        expired.1.start();
        expired.2.await.unwrap().unwrap();
    }
    dialing.stop().await;
    serving.stop().await;
}

impl Panel {
    fn static_cli(&self, leaf: &str) -> crate::Cli {
        crate::Cli {
            config: Some(self.dir.path().join("node.toml")),
            mesh_ca: vec![self.path("ca.pem")],
            peer_cert: Some(self.path(leaf)),
            peer_key: Some(self.path("key.pem")),
            ..Default::default()
        }
    }

    async fn static_listener(
        &self,
        leaf: &str,
        permitted: &Value,
    ) -> (
        SocketAddr,
        moq_relay::shutdown::Trigger,
        JoinHandle<Result<()>>,
    ) {
        let mut cli = self.static_cli(leaf);
        cli.cluster_listen = Some(SocketAddr::new(self.addr.ip(), 0).to_string());
        cli.peers.push(crate::Endpoint {
            cert_hashes: vec![crate::CertificateHash::Text(
                permitted["hash"].as_str().unwrap().into(),
            )],
            ..Default::default()
        });
        let config = crate::test::resolve(cli);
        let mut relay = moq_relay::Relay::load(config.relay).await.unwrap();
        let addr = relay.cluster_addr().unwrap();
        let trigger = relay.shutdown_trigger().clone();
        tokio::spawn(crate::admit_loop(
            relay.admissions().unwrap(),
            config.policy,
        ));
        (addr, trigger, tokio::spawn(relay.run()))
    }
}

#[tokio::test]
async fn static_and_control_dials_reject_another_leaf_under_the_same_ca_and_ip() {
    tokio::task::LocalSet::new().run_until(pins()).await;
}

async fn pins() {
    let mesh = Mesh::new();
    let mut client = Panel::new(mesh.clone(), "client", false).await;
    client.snapshot["kixel"] = json!(false);
    let mut dialing = client.start(&[]).await;
    let client_cert = client.certificate().await;
    let mut server = Panel::new(mesh, "server", false).await;
    server.snapshot["kixel"] = json!(false);
    server.snapshot["peers"] = json!([client.peer(&client_cert)]);
    let serving = server.start(&[]).await;
    let server_cert = server.certificate().await;
    let allowed = server.peer(&server_cert);
    let unlisted = server.peer(&client_cert);
    client.snapshot["peers"] = json!([allowed]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    client.snapshot["peers"][0]["cert_hashes"] = json!([client_cert, server_cert]);
    client.snapshot["revoked_certs"] = json!([server_cert["hash"]]);
    client.apply(&mut dialing).await;
    dialing.links(0).await;
    refused(dialing.live.cluster.peers()).await;
    client.snapshot["peers"] = json!([]);
    client.apply(&mut dialing).await;
    let mut peers = dialing.live.cluster.peers();
    timeout(WAIT, async {
        while !peers.changed().await.unwrap().peers.is_empty() {}
    })
    .await
    .unwrap();
    client.snapshot["revoked_certs"] = json!([]);
    client.snapshot["peers"] = json!([unlisted]);
    client.apply(&mut dialing).await;
    refused(dialing.live.cluster.peers()).await;
    client.snapshot["peers"] = json!([allowed]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    client.snapshot["peers"] = json!([]);
    client.apply(&mut dialing).await;
    dialing.links(0).await;
    dialing.stop().await;
    // The same client credentials and target succeed with the right CLI pin.
    let good = server_cert["hash"].as_str().unwrap();
    let wrong = client_cert["hash"].as_str().unwrap();
    for (pins, revoke, accept) in [
        (good.to_string(), false, true),
        (wrong.to_string(), false, false),
        (format!("{wrong},cert={good}"), true, false),
    ] {
        let mut cli = client.static_cli("leaf.pem");
        cli.peers = crate::test::parse([
            "--peer".into(),
            format!("https://{},cert={pins}", server.addr).into(),
        ])
        .peers;
        if revoke {
            cli.revoked_certs.insert(good.into());
        }
        let config = crate::test::resolve(cli);
        let mut relay = moq_relay::Relay::load(config.relay).await.unwrap();
        let mut peers = relay.cluster().peers();
        let trigger = relay.shutdown_trigger().clone();
        tokio::spawn(crate::admit_loop(
            relay.admissions().unwrap(),
            config.policy,
        ));
        let task = tokio::spawn(relay.run());
        if accept {
            timeout(WAIT, async {
                while !peers
                    .changed()
                    .await
                    .unwrap()
                    .peers
                    .iter()
                    .any(|p| !p.connections.is_empty())
                {}
            })
            .await
            .unwrap();
        } else {
            refused(peers).await;
        }
        trigger.start();
        task.await.unwrap().unwrap();
    }
    serving.stop().await;
}

async fn refused(mut peers: moq_relay::cluster::Peers) {
    // Observe a registered dial for the same refusal window as the proxy
    // integration tests. A transient successful handshake counts as a failure.
    let snapshot = timeout(WAIT, async {
        loop {
            let snapshot = peers.changed().await.unwrap();
            if !snapshot.peers.is_empty() {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert!(snapshot.peers[0].connections.is_empty());
    let last = snapshot.peers[0].last_connected;
    assert!(
        timeout(Duration::from_secs(1), async {
            loop {
                let snapshot = peers.changed().await.unwrap();
                let peer = &snapshot.peers[0];
                if peer.last_connected != last || !peer.connections.is_empty() {
                    return;
                }
            }
        })
        .await
        .is_err(),
        "dial reached the wrong server leaf"
    );
}

#[tokio::test]
async fn offline_boot_accepts_only_the_last_authorized_mesh() {
    tokio::task::LocalSet::new().run_until(offline()).await;
}

async fn offline() {
    let mesh = Mesh::new();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(mesh, "client", false).await;
    let client_node = client.start(&[]).await;
    let cert = client.certificate().await;
    server.snapshot["peers"] = json!([client.peer(&cert)]);
    server.snapshot["revoked_certs"] = json!(["aa".repeat(32)]);
    let mut node = server.start(&[]).await;
    server.stream_started().await;
    let connection = client.connect(server.addr).await.unwrap();
    server.snapshot["peers"] = json!([]);
    server.apply(&mut node).await;
    let _ = timeout(WAIT, connection.closed()).await.unwrap();
    assert!(client.connect(server.addr).await.is_err());
    server.snapshot["extra"] = json!({"future":true});
    let mut peer = client.peer(&cert);
    let fields = peer.as_object_mut().unwrap();
    fields.remove("dial");
    fields.remove("accept");
    fields.insert("another_field".into(), json!(123));
    server.snapshot["peers"] = json!([peer]);
    server.apply(&mut node).await;
    let live = client.connect(server.addr).await.unwrap();
    let previous = fs::read(server.path("snapshot.json")).unwrap();
    let previous_ca = fs::read(server.path("ca.pem")).unwrap();
    let mut invalid = server.snapshot.clone();
    invalid["peers"][0]["url"] = json!(format!("https://{}//.cluster/invalid", client.addr));
    invalid["kixel"] = json!(false);
    invalid["mesh_ca"] = json!(format!(
        "{}{}",
        server.snapshot["mesh_ca"].as_str().unwrap(),
        Mesh::new().root
    ));
    server.events.send_replace(invalid);
    server.stream_started().await;
    assert!(node.rx.try_recv().is_err());
    assert!(live.connected());
    assert_eq!(fs::read(server.path("snapshot.json")).unwrap(), previous);
    assert_eq!(fs::read(server.path("ca.pem")).unwrap(), previous_ca);
    live.close().await.unwrap();
    node.stop().await;
    // The stopped node kept retrying, and its attempts must not count as the next one's.
    while server.streams.try_recv().is_ok() {}
    // Restart against a well-formed snapshot addressed to a different node.
    let mut foreign = server.snapshot.clone();
    foreign["id"] = json!("another");
    foreign["peers"] = json!([]);
    server.events.send_replace(foreign);
    let (mut task, mut rx) = server.launch(&[]);
    let live = observe(&mut task, &mut rx).await;
    let mut cached = Node { task, rx, live };
    let first = server.stream_started().await;
    let second = server.stream_started().await;
    assert!(second - first >= moq_net::reconnect::Backoff::default().initial);
    assert_eq!(fs::read(server.path("snapshot.json")).unwrap(), previous);
    let connection = client.connect(server.addr).await.unwrap();
    server.apply(&mut cached).await;
    assert!(connection.connected());
    connection.close().await.unwrap();
    cached.stop().await;
    server.server.abort();
    let _ = (&mut server.server).await;
    for name in [
        "key.pem",
        "leaf.pem",
        "ca.pem",
        "snapshot.json",
        "identity.json",
    ] {
        let bytes = fs::read(server.path(name)).unwrap();
        assert!(!String::from_utf8(bytes).unwrap().contains(TOKEN));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(server.path(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    let old = fs::read(server.path("leaf.pem")).unwrap();
    let node = server.start(&[]).await;
    client
        .connect(server.addr)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    assert_eq!(old, fs::read(server.path("leaf.pem")).unwrap());
    node.stop().await;
    client_node.stop().await;
}

#[tokio::test]
async fn invalid_snapshots_preserve_the_live_tunnel_until_a_verified_revocation() {
    tokio::task::LocalSet::new()
        .run_until(continuity(Interruption::Invalid))
        .await;
}

#[tokio::test]
async fn stream_refusals_preserve_traffic_until_a_verified_revocation() {
    tokio::task::LocalSet::new()
        .run_until(continuity(Interruption::Stream))
        .await;
}

#[tokio::test]
async fn renewal_refusals_preserve_traffic_until_a_verified_revocation() {
    tokio::task::LocalSet::new()
        .run_until(continuity(Interruption::Renewal))
        .await;
}

enum Interruption {
    Invalid,
    Stream,
    Renewal,
}

async fn continuity(interruption: Interruption) {
    let mesh = Mesh::direct();
    let mut server = Panel::new(mesh.clone(), "server", false).await;
    let mut client = Panel::new(
        mesh,
        "client",
        !matches!(interruption, Interruption::Stream),
    )
    .await;
    let mut serving = server
        .start(&["--expose", &format!("tcp={}", echo_server().await)])
        .await;
    let mut dialing = client.start(&["--dial", "127.0.0.1:0=tcp"]).await;
    client.stream_started().await;
    let client_cert = client.certificate().await;
    let server_cert = server.certificate().await;
    // Only the client dials, so the proxy must use the link under test.
    let unused = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
    let mut peer = client.peer(&client_cert);
    peer["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
    server.snapshot["peers"] = json!([peer]);
    server.apply(&mut serving).await;
    client.snapshot["peers"] = json!([server.peer(&server_cert)]);
    client.apply(&mut dialing).await;
    let ids = dialing.links(1).await;
    let mut tcp = traffic(&dialing, dialing.live.bound[0]).await;
    let cached = fs::read(client.path("snapshot.json")).unwrap();
    let ca = fs::read(client.path("ca.pem")).unwrap();
    client.snapshot["revoked_certs"] = json!([server_cert["hash"]]);
    if matches!(interruption, Interruption::Invalid) {
        invalid_updates(&mut client, server.addr).await;
    } else {
        let stream = matches!(interruption, Interruption::Stream);
        let status = if stream {
            &client.stream_status
        } else {
            &client.status
        };
        let identity = fs::read(client.path("identity.json")).unwrap();
        let backoff = moq_net::reconnect::Backoff::default();
        let mut delay = backoff.initial;
        let mut previous = None;
        let codes = [402, 404, 409, 307];
        status.set(codes);
        if stream {
            client.events.send_replace(json!("{")); // force a reconnect
            delay *= backoff.multiplier;
        }
        for code in codes {
            let (observed, at) = timeout(WAIT, client.refusals.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(observed, code);
            if let Some(last) = previous {
                assert!(at - last >= delay);
                delay *= backoff.multiplier;
            }
            previous = Some(at);
            assert_eq!(identity, fs::read(client.path("identity.json")).unwrap());
            assert_eq!(ids, dialing.links(1).await);
            echo(&mut tcp).await;
            echo(&mut TcpStream::connect(dialing.live.bound[0]).await.unwrap()).await;
        }
        status.set([200]);
    }
    if !matches!(interruption, Interruption::Stream) {
        // A broken stream does not block renewal. A refused CSR is retried.
        let renewed = client.certificate().await;
        assert_ne!(renewed["hash"], client_cert["hash"]);
        client.installed(&renewed).await;
    }
    assert_eq!(cached, fs::read(client.path("snapshot.json")).unwrap());
    assert_eq!(ca, fs::read(client.path("ca.pem")).unwrap());
    assert!(dialing.rx.try_recv().is_err());
    assert_eq!(ids, dialing.links(1).await);
    echo(&mut tcp).await;
    echo(&mut TcpStream::connect(dialing.live.bound[0]).await.unwrap()).await;
    client.apply(&mut dialing).await;
    dialing.links(0).await;
    assert!(!matches!(timeout(WAIT, tcp.read(&mut [0])).await.unwrap(), Ok(n) if n > 0));
    let saved: Value =
        serde_json::from_slice(&fs::read(client.path("snapshot.json")).unwrap()).unwrap();
    assert_eq!(saved["revoked_certs"], client.snapshot["revoked_certs"]);
    dialing.stop().await;
    serving.stop().await;
}

async fn invalid_updates(client: &mut Panel, server: SocketAddr) {
    let mut invalid = client.snapshot.clone();
    invalid["kixel"] = json!(false);
    invalid["mesh_ca"] = json!(Mesh::direct().root);
    invalid["peers"][0]["url"] = json!(format!("https://{server}//.cluster/bad"));
    let sent = Instant::now();
    client.events.send_replace(invalid);
    let retry = moq_net::reconnect::Backoff::default();
    let first = client.stream_started().await;
    assert!(first - sent >= retry.initial);
    client.events.send_replace(json!("{"));
    let second = client.stream_started().await;
    assert!(second - first >= retry.initial * retry.multiplier);
    let third = client.stream_started().await;
    assert!(third - second >= retry.initial * retry.multiplier.pow(2));
}

#[tokio::test]
async fn a_new_issuer_between_enrollment_and_startup_requires_a_fresh_leaf() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut panel = Panel::new(old.clone(), "server", false).await;
            // A valid, stale cache must not override the newer policy.
            panel.start(&[]).await.stop().await;
            panel.attempted().await;
            panel.certificate().await;
            panel.snapshot["mesh_ca"] = json!(new.root);
            panel.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            panel.events.send_replace(panel.snapshot.clone());
            let (mut task, mut rx) = panel.launch(&[]);
            let stale = panel.attempted().await;
            panel.certificate().await;
            let retry = panel.attempted().await;
            assert!(retry - stale >= moq_net::reconnect::Backoff::default().initial);
            panel.certificate().await;
            let saved: Value =
                serde_json::from_slice(&fs::read(panel.path("snapshot.json")).unwrap()).unwrap();
            assert_eq!(saved["revoked_certs"], panel.snapshot["revoked_certs"]);
            assert!(rx.try_recv().is_err());
            panel.authority.send_replace(new.clone());
            let fresh = panel.certificate().await;
            let live = observe(&mut task, &mut rx).await;
            panel.installed(&fresh).await;
            assert_eq!(fs::read_to_string(panel.path("ca.pem")).unwrap(), new.root);
            Node { task, rx, live }.stop().await;
        })
        .await;
}

#[tokio::test]
async fn live_issuer_revocation_reenrolls_and_recovers_links() {
    tokio::task::LocalSet::new()
        .run_until(revoke_issuer())
        .await;
}

async fn revoke_issuer() {
    let old = Mesh::direct();
    let new = Mesh::direct();
    let mut server = Panel::new(old.clone(), "server", false).await;
    let mut client = Panel::new(old.clone(), "client", false).await;
    let mut dialing = client.start(&[]).await;
    let old_client = client.certificate().await;
    client.attempted().await;
    server.snapshot["peers"] = json!([client.peer(&old_client)]);
    let mut serving = server.start(&[]).await;
    let old_server = server.certificate().await;
    client.snapshot["peers"] = json!([server.peer(&old_server)]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    let inbound = server.connect(client.addr).await.unwrap();

    // Both original leaves are valid for an hour. The panel withdraws the
    // issuer and the unexpired leaves before the CSR endpoint catches up.
    for panel in [&mut client, &mut server] {
        panel.snapshot["mesh_ca"] = json!(new.root);
        panel.snapshot["revoked_certs"] = json!([
            fingerprint(&old.root),
            old_client["hash"],
            old_server["hash"]
        ]);
        panel.snapshot["peers"] = json!([]);
    }
    client.status.set([503, 200]);
    client.apply(&mut dialing).await;
    let first = client.attempted().await;
    let _ = timeout(WAIT, inbound.closed())
        .await
        .expect("old issuer still admitted");
    dialing.links(0).await;
    let second = client.attempted().await;
    let retry = moq_net::reconnect::Backoff::default();
    assert!(second - first >= retry.initial);
    client.certificate().await; // The old signer still answers successfully.
    let third = client.attempted().await;
    assert!(third - second >= retry.initial * retry.multiplier);
    client.certificate().await;
    assert_eq!(
        fingerprint(&fs::read_to_string(client.path("leaf.pem")).unwrap()),
        old_client["hash"]
    );
    assert_eq!(fs::read_to_string(client.path("ca.pem")).unwrap(), new.root);
    server.authority.send_replace(new.clone());
    client.authority.send_replace(new);
    server.apply(&mut serving).await;
    let fresh_client = client.certificate().await;
    let fresh_server = server.certificate().await;
    client.installed(&fresh_client).await;
    server.installed(&fresh_server).await;
    server.snapshot["peers"] = json!([client.peer(&fresh_client)]);
    server.apply(&mut serving).await;
    client.snapshot["peers"] = json!([server.peer(&fresh_server)]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    serving.links(1).await;
    // Withdraw the restored peer and prove both directions close before
    // teardown. Otherwise each live dial may reconnect as the other drains.
    client.snapshot["peers"] = json!([]);
    client.apply(&mut dialing).await;
    dialing.links(0).await;
    serving.links(0).await;
    dialing.stop().await;
    serving.stop().await;
}

#[tokio::test]
async fn bad_renewals_keep_the_verified_identity_and_live_sessions() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::direct();
            let mut server = Panel::new(mesh.clone(), "server", true).await;
            let mut client = Panel::new(mesh, "client", false).await;
            let dialing = client.start(&[]).await;
            let cert = client.certificate().await;
            server.snapshot["peers"] = json!([client.peer(&cert)]);
            let serving = server.start(&[]).await;
            let old = server.certificate().await;
            server.attempted().await;
            let inbound = client.connect(server.addr).await.unwrap();
            let cached = fs::read(server.path("identity.json")).unwrap();
            server.corrupt_csr.store(true, Ordering::SeqCst);
            let first = server.attempted().await;
            let bad = server.certificate().await;
            assert_eq!(bad["hash"], "00".repeat(32));
            let second = server.attempted().await;
            server.certificate().await;
            assert!(second - first >= moq_net::reconnect::Backoff::default().initial);
            assert_eq!(cached, fs::read(server.path("identity.json")).unwrap());
            assert_eq!(
                fingerprint(&fs::read_to_string(server.path("leaf.pem")).unwrap()),
                old["hash"]
            );
            server.corrupt_csr.store(false, Ordering::SeqCst);
            let fresh = server.certificate().await;
            server.installed(&fresh).await;
            assert!(inbound.connected());
            inbound.close().await.unwrap();
            serving.stop().await;
            dialing.stop().await;
        })
        .await;
}

async fn stopped_by_status(task: JoinHandle<Result<()>>, status: u16) {
    let error = timeout(WAIT, task).await.unwrap().unwrap().unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<reqwest::StatusCode>()
            .unwrap()
            .as_u16(),
        status
    );
    assert!(
        error.to_string().contains(&format!("HTTP {status}")),
        "{error}"
    );
}

#[tokio::test]
async fn credential_refusals_stop_renewal() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for code in [401, 403] {
                let mut panel = Panel::new(Mesh::direct(), "server", false).await;
                let mut node = panel.start(&[]).await;
                panel.status.set([code]);
                panel.snapshot["mesh_ca"] = json!(Mesh::direct().root);
                panel.apply(&mut node).await;
                stopped_by_status(node.task, code).await;
            }
        })
        .await;
}

#[tokio::test]
async fn credential_refusals_stop_stream() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for code in [401, 403] {
                let panel = Panel::new(Mesh::direct(), "server", false).await;
                let node = panel.start(&[]).await;
                panel.stream_status.set([code]);
                panel.events.send_replace(json!("{"));
                stopped_by_status(node.task, code).await;
            }
        })
        .await;
}

#[tokio::test]
async fn invalid_updates_never_extend_the_last_grant() {
    tokio::task::LocalSet::new()
        .run_until(grant_deadline(false))
        .await;
}

#[tokio::test]
async fn ongoing_refusals_never_extend_the_last_grant() {
    tokio::task::LocalSet::new()
        .run_until(grant_deadline(true))
        .await;
}

async fn grant_deadline(refusals: bool) {
    let mesh = Mesh::direct();
    let mut server = Panel::new(mesh.clone(), "server", refusals).await;
    let mut client = Panel::new(mesh, "client", false).await;
    let dialing = client.start(&[]).await;
    let cert = client.certificate().await;
    let mut peer = client.peer(&cert);
    // Put the grant deadline between the server's half-life CSR and expiry.
    let deadline = OffsetDateTime::now_utc() + WAIT * 3 / 4;
    peer["cert_hashes"][0]["expires"] = json!(deadline.unix_timestamp());
    server.snapshot["peers"] = json!([peer]);
    let serving = server.start(&[]).await;
    server.stream_started().await;
    let link = client.connect(server.addr).await.unwrap();
    let mut invalid = server.snapshot.clone();
    invalid["peers"][0]["cert_hashes"] = json!([cert]);
    invalid["id"] = json!("another");
    if refusals {
        server.status.set([409]);
        server.stream_status.set([404]);
    }
    server.events.send_replace(invalid);
    if refusals {
        timeout(WAIT, async {
            let mut seen = std::collections::BTreeSet::new();
            while seen.len() < 2 {
                seen.insert(server.refusals.recv().await.unwrap().0);
            }
            assert_eq!(seen, [404, 409].into());
        })
        .await
        .unwrap();
    } else {
        server.stream_started().await;
    }
    assert!(link.connected());
    let _ = timeout(WAIT, link.closed())
        .await
        .expect("invalid grant extension");
    assert!(client.connect(server.addr).await.is_err());
    serving.stop().await;
    dialing.stop().await;
}

#[tokio::test]
async fn invalid_boot_needs_cache() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let panel = Panel::new(Mesh::direct(), "server", false).await;
            panel.events.send_replace(json!("{"));
            let error = timeout(WAIT, panel.launch(&[]).0)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(
                error.to_string().contains("no cached mesh policy"),
                "{error}"
            );
            assert!(!panel.path("snapshot.json").exists());
        })
        .await;
}

fn token(signing: &moq_auth::SigningKey, id: &str) -> String {
    let claims = moq_auth::Claims::default()
        .with_root("project")
        .with_id(id.parse::<moq_auth::TokenId>().unwrap())
        .with_publish(["".parse().unwrap()])
        .with_subscribe([if id == "a" { "camera" } else { "" }.parse().unwrap()])
        .with_expires(kio::clock::Wall::now() + Duration::from_mins(15));
    signing.sign(&claims).unwrap().to_string()
}

// A node whose public listener serves clients holding the project's JWTs.
async fn public(mesh: &Arc<Mesh>, name: &str, signing: &moq_auth::SigningKey) -> Panel {
    let mut panel = Panel::new(mesh.clone(), name, false).await;
    let key = KeyPair::generate().unwrap();
    let csr = CertificateParams::new(["localhost".to_owned()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let cert = mesh.sign(
        CertificateSigningRequestParams::from_pem(&csr).unwrap(),
        false,
    );
    let root = panel.dir.path();
    fs::write(root.join("public.pem"), cert["certPem"].as_str().unwrap()).unwrap();
    fs::write(root.join("public.key"), key.serialize_pem()).unwrap();
    fs::write(
        root.join("node.toml"),
        format!(
            "[listen]\nbind='127.0.0.1:0'\n[listen.tls]\ncert={:?}\nkey={:?}\n",
            root.join("public.pem"),
            root.join("public.key")
        ),
    )
    .unwrap();
    panel.snapshot["auth_keys"] = json!([signing.verifying().unwrap().to_jwk()]);
    panel
}

async fn upstream(mesh: &Arc<Mesh>, name: &str, signing: &moq_auth::SigningKey) -> (Panel, Node) {
    let mut panel = public(mesh, name, signing).await;
    panel.snapshot["kixel"] = json!(false);
    let node = panel.start(&[]).await;
    (panel, node)
}

fn upstream_entry(node: &Node, jwt: &str) -> Value {
    json!({"url":format!("https://localhost:{}/project",node.live.public.port()),"root":"project","token":jwt,"dial":[],"accept":[]})
}

#[tokio::test]
async fn upstream_jwts_project_root_and_no_transit() {
    tokio::task::LocalSet::new().run_until(upstreams()).await;
}

async fn upstreams() {
    let mesh = Mesh::new();
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let (mut a_panel, a) = upstream(&mesh, "a", &signing).await;
    let (_b_panel, b) = upstream(&mesh, "b", &signing).await;
    let mut edge = Panel::new(mesh, "edge", false).await;
    edge.snapshot["kixel"] = json!(false);
    edge.snapshot["upstreams"] = json!([
        upstream_entry(&a, &token(&signing, "a")),
        upstream_entry(&b, &token(&signing, "b"))
    ]);
    let mut node = edge.start(&[]).await;
    let ids = node.links(2).await;
    let mut routes = b.live.cluster.origin.consume().routes();
    let _cam = a
        .live
        .cluster
        .origin
        .route("project/camera", Default::default())
        .unwrap();
    let mut incoming = node.live.cluster.origin.consume().routes();
    timeout(WAIT, async {
        while let Some(event) = incoming.next().await {
            if event.announce.prefix.as_str() == "project/camera" {
                return;
            }
        }
        panic!("origin closed");
    })
    .await
    .expect("project root missing or doubled");
    edge.snapshot["upstreams"][0]["token"] = json!(token(&signing, "refreshed"));
    edge.apply(&mut node).await;
    // Only the refreshed token includes the second path. Seeing it on
    // the same session proves that the live credential actually changed.
    let _second = a
        .live
        .cluster
        .origin
        .route("project/second", Default::default())
        .unwrap();
    timeout(WAIT, async {
        while let Some(event) = incoming.next().await {
            if event.announce.prefix.as_str() == "project/second" {
                return;
            }
        }
        panic!("origin closed");
    })
    .await
    .expect("refreshed JWT scope missing");
    let _local = node
        .live
        .cluster
        .origin
        .route("project/local", Default::default())
        .unwrap();
    timeout(WAIT, async {
        while let Some(event) = routes.next().await {
            let path = event.announce.prefix.as_str();
            assert_ne!(path, "project/camera", "upstream A transited to upstream B");
            if path == "project/local" {
                return;
            }
        }
        panic!("origin closed");
    })
    .await
    .expect("local route missing");
    assert_eq!(node.links(2).await, ids);

    // A newly dialed client sees the latest project verification keys.
    let mut config = moq_tokio::connect::Config::default();
    config.tls.root = vec![edge.path("ca.pem")];
    let port = a.live.public.port();
    let connect = || {
        let url: url::Url = format!("https://localhost:{}/project", port)
            .parse()
            .unwrap();
        config
            .clone()
            .init(Default::default())
            .unwrap()
            .with_reconnect(false)
            .with_credentials(vec![token(&signing, "viewer").parse().unwrap()])
            .connect(url)
    };
    connect().await.unwrap().close().await.unwrap();
    a_panel.snapshot["auth_keys"] = json!([]);
    let mut a = a;
    a_panel.apply(&mut a).await;
    assert!(connect().await.is_err());
    node.stop().await;
    // A valid first-time client reaching the old listener during the
    // toggle should get GOAWAY, not a permanent authentication failure.
    let mut shutdown = a.live.shutdown.clone();
    let guard = shutdown.serve();
    a_panel.snapshot["kixel"] = json!(true);
    a_panel.snapshot["auth_keys"] = json!([signing.verifying().unwrap().to_jwk()]);
    a_panel.events.send_replace(a_panel.snapshot.clone());
    timeout(WAIT, shutdown.started()).await.unwrap();
    let viewer = timeout(WAIT, connect()).await.unwrap().unwrap();
    drop(viewer);
    drop(guard);
    a.live = observe(&mut a.task, &mut a.rx).await;
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_local_startup_error_cannot_undo_panel_revocations() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::new();
            let mut client = Panel::new(mesh.clone(), "client", false).await;
            let mut server = Panel::new(mesh, "server", false).await;
            let dialing = client.start(&[]).await;
            let cert = client.certificate().await;
            server.snapshot["peers"] = json!([client.peer(&cert)]);
            let serving = server.start(&[]).await;
            client
                .connect(server.addr)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
            serving.stop().await;

            let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mapping = format!("{}=echo", occupied.local_addr().unwrap());
            server.snapshot["revoked_certs"] = json!([cert["hash"]]);
            server.events.send_replace(server.snapshot.clone());
            let error = timeout(WAIT, server.launch(&["--dial", &mapping]).0)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(error.to_string().contains("bind dial listener"), "{error}");
            server.server.abort();
            let _ = (&mut server.server).await;
            let offline = server.start(&[]).await;
            assert!(client.connect(server.addr).await.is_err());
            offline.stop().await;
            dialing.stop().await;
        })
        .await;
}

#[tokio::test]
async fn simultaneous_toggle_and_revocation_close_links_before_drain() {
    tokio::task::LocalSet::new()
        .run_until(toggle_revoke())
        .await;
}

async fn toggle_revoke() {
    let mesh = Mesh::new();
    let mut client = Panel::new(mesh.clone(), "client", false).await;
    let mut server = Panel::new(mesh, "server", false).await;
    client.slow_drain();
    let mut dialing = client.start(&[]).await;
    let client_cert = client.certificate().await;
    server.snapshot["peers"] = json!([client.peer(&client_cert)]);
    let serving = server.start(&[]).await;
    let cert = server.certificate().await;
    client.snapshot["peers"] = json!([server.peer(&cert)]);
    client.apply(&mut dialing).await;
    dialing.links(1).await;
    let inbound = server.connect(client.addr).await.unwrap();
    // An outstanding client keeps the old relay in GOAWAY long enough
    // to inspect the mesh, independent of how fast the peers cooperate.
    let mut shutdown = dialing.live.shutdown.clone();
    assert_eq!(shutdown.drain_timeout, Duration::from_mins(1));
    let guard = shutdown.serve();
    client.snapshot["kixel"] = json!(false);
    client.snapshot["revoked_certs"] = json!([cert["hash"]]);
    client.events.send_replace(client.snapshot.clone());
    timeout(WAIT, shutdown.started()).await.unwrap();
    assert!(dialing.live.cluster.peers().snapshot().peers.is_empty());
    let _ = timeout(WAIT, inbound.closed())
        .await
        .expect("inbound link survived the toggle");
    assert!(server.connect(client.addr).await.is_err());
    // A second event during the drain must reach disk before the new
    // generation starts, without restoring the old generation's grants.
    client.snapshot["revoked_certs"] = json!([cert["hash"], "aa".repeat(32)]);
    client.events.send_replace(client.snapshot.clone());
    timeout(WAIT, async {
        loop {
            let cached: Value =
                serde_json::from_slice(&fs::read(client.path("snapshot.json")).unwrap()).unwrap();
            if cached["revoked_certs"] == client.snapshot["revoked_certs"] {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("control stalled during drain");
    drop(guard);
    dialing.live = observe(&mut dialing.task, &mut dialing.rx).await;
    assert!(dialing.live.cluster.kixel().is_none());
    assert!(dialing.live.cluster.peers().snapshot().peers.is_empty());
    dialing.stop().await;
    serving.stop().await;
}

#[tokio::test]
async fn disabled_tunnels_refuse_startup_and_rebuild_on_change() {
    tokio::task::LocalSet::new().run_until(toggle()).await;
}

async fn toggle() {
    let mut panel = Panel::new(Mesh::new(), "edge", false).await;
    panel.snapshot["kixel"] = json!(false);
    panel.events.send_replace(panel.snapshot.clone());
    for args in [
        ["--expose", "tcp=127.0.0.1:8000"],
        ["--dial", "127.0.0.1:0=tcp"],
    ] {
        let err = timeout(WAIT, panel.launch(&args).0)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("kixel: false"), "{err}");
    }
    panel.snapshot["kixel"] = json!(true);
    // Bound again below once the node has released them.
    let bound = [(); 2].map(|()| unused(Ipv4Addr::LOCALHOST.into()));
    let mut node = panel
        .start(&[
            "--expose",
            "echo=127.0.0.1:8000",
            "--dial",
            &format!("{}=tcp", bound[0]),
            "--dial",
            &format!("udp://{}=udp", bound[1]),
        ])
        .await;
    assert_eq!(node.live.bound, bound);
    assert!(TcpListener::bind(bound[0]).await.is_err());
    assert!(UdpSocket::bind(bound[1]).is_err());
    for enabled in [false, true] {
        let old = node.live.cluster.id();
        panel.snapshot["kixel"] = json!(enabled);
        panel.apply(&mut node).await;
        assert_ne!(node.live.cluster.id(), old);
        assert_eq!(node.live.cluster.kixel().is_some(), enabled);
        if enabled {
            assert_eq!(node.live.bound.len(), 2);
            assert!(TcpListener::bind(node.live.bound[0]).await.is_err());
            assert!(UdpSocket::bind(node.live.bound[1]).is_err());
        } else {
            assert!(node.live.bound.is_empty());
            TcpListener::bind(bound[0]).await.unwrap();
            UdpSocket::bind(bound[1]).unwrap();
        }
    }
    node.stop().await;
}

#[test]
fn reject_mixed_credentials_invalid_addresses_and_foreign_snapshots() {
    moq_tokio::crypto::install_default();
    for url in [
        "http://control.example/v1/projects/p/sites/s/nodes/n",
        "https://example.com/",
        "https://example.com/v1/projects/p/sites/s/nodes/n?secret",
        "https://secret@example.com/v1/projects/p/sites/s/nodes/n",
        "https://example.com/v1/projects/p/sites//nodes/n",
    ] {
        assert!(Api::new(url, TOKEN.into()).is_err());
    }
    let url = "https://example.com/v1/projects/p/sites/s/nodes/n";
    assert!(Api::new(url, TOKEN.into()).is_ok());
    assert!(crate::Cli::parse(["--control-token".into(), TOKEN.into()]).is_err());
    let cli = crate::Cli {
        control: Some(url.into()),
        token_file: Some("unused".into()),
        ..Default::default()
    };
    assert!(
        cli.resolve()
            .err()
            .unwrap()
            .to_string()
            .contains("--control owns")
    );
    for addr in ["192.0.2.1:443", "[::1]:443", "10.0.0.1:0"] {
        assert!(lan::advertised(addr.parse().unwrap(), &lan::System).is_err());
    }
    let snapshot: Snapshot = serde_json::from_value(json!({
        "id":"another","mesh_ca":Mesh::new().root,"auth_keys":[],"kixel":false,
        "peers":[],"upstreams":[],"revoked_certs":[]
    }))
    .unwrap();
    assert!(snapshot.plan("another").is_ok());
    assert!(snapshot.plan("n").is_err());
}

#[tokio::test]
async fn a_rejected_credential_cannot_unlock_cached_state() {
    tokio::task::LocalSet::new().run_until(denied()).await;
}

async fn denied() {
    let panel = Panel::new(Mesh::new(), "node", false).await;
    panel.start(&[]).await.stop().await;
    for status in [408, 429, 503] {
        panel.status.set([status]);
        panel.start(&[]).await.stop().await;
    }
    for endpoint in [&panel.status, &panel.stream_status] {
        panel.status.set([200]);
        for code in [401, 402, 403, 404, 409, 307] {
            endpoint.set([code]);
            stopped_by_status(panel.launch(&[]).0, code).await;
        }
        endpoint.set([200]);
    }
    // A denial is authoritative, even though a valid offline boot is possible.
    fs::write(panel.dir.path().join("control.token"), "invalid").unwrap();
    stopped_by_status(panel.launch(&[]).0, 401).await;
}
