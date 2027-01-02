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
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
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

mod reports;
mod roam;
mod timing;
pub(super) use timing::Timers;
use timing::{Steps, Wake, expired_at, expiry, timestamp};

const LIFETIME: Duration = Duration::from_hours(1);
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
    let candidates = lan::interfaces().unwrap();
    let ip = candidates
        .iter()
        .find(|candidate| {
            candidate.ip.is_ipv4() && identity::private(candidate.ip) && !candidate.local_bridge
        })
        .or_else(|| {
            candidates
                .iter()
                .find(|candidate| candidate.ip.is_ipv4() && identity::private(candidate.ip))
        })
        .expect("test needs a private LAN interface")
        .ip;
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
    serial: AtomicU64,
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
            serial: AtomicU64::new(1),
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
            serial: AtomicU64::new(1),
            signer: Issuer::new(params, key),
            intermediate: String::new(),
        })
    }

    fn sign(&self, mut request: CertificateSigningRequestParams, expires: OffsetDateTime) -> Value {
        request.params.serial_number = Some(self.serial.fetch_add(1, Ordering::Relaxed).into());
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
    pub(super) policy: crate::Policy,
    pub(super) reporter: report::Reporter,
    pub(super) roots: watch::Receiver<String>,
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
    refusals: mpsc::UnboundedReceiver<u16>,
    stream_status: Replies,
    corrupt_csr: Arc<AtomicBool>,
    authority: watch::Sender<Arc<Mesh>>,
    status: Replies,
    timers: Option<Timers>,
    issued_at: watch::Sender<Option<Wall>>,
}

fn bearer(headers: &HeaderMap) {
    assert_eq!(headers["authorization"], format!("Bearer {TOKEN}"));
}

impl Panel {
    async fn new(mesh: Arc<Mesh>, id: &str) -> Self {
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
        let (issued_at, time) = watch::channel(None::<Wall>);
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
                            let _ = csr_failed.send(status.as_u16());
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
                        let now = time
                            .borrow()
                            .map_or_else(OffsetDateTime::now_utc, timestamp);
                        let mut response = signer.borrow().sign(csr, now + LIFETIME);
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
                        let _ = stream_failed.send(status.as_u16());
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
            timers: None,
            issued_at,
        }
    }

    fn stepped(&mut self) -> Steps {
        let (enrollment, csr) = mpsc::unbounded_channel();
        let (reconnect, stream) = mpsc::unbounded_channel();
        let now = self.issued_at.clone();
        now.send_replace(Some(Wall::now()));
        self.timers = Some(Timers {
            enrollment,
            reconnect,
            now: now.clone(),
        });
        Steps { csr, stream, now }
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
        control.api.timers = self.timers.clone();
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

    fn serial(&self) -> String {
        let pem = fs::read_to_string(self.path("leaf.pem")).unwrap();
        let chain = identity::certs(&pem).unwrap();
        x509_parser::parse_x509_certificate(&chain[0])
            .unwrap()
            .1
            .raw_serial_as_string()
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
        self.connect_trusting(addr, self.path("ca.pem")).await
    }

    /// The listener reloads its identity and roots from disk on a file watcher
    /// that signals nobody, so dial until it presents `cert`.
    async fn connect_renewed(&self, addr: SocketAddr, cert: &Value) -> moq_tokio::Connection {
        timeout(WAIT, async {
            loop {
                if let Ok(connection) = self.connect(addr).await
                    && let Some(live) = connection.live()
                    && let Some(identity) = live.peer_identity
                    && identity.fingerprint().unwrap() == cert["hash"].as_str().unwrap()
                {
                    return connection;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("listener never presented the renewed certificate")
    }

    async fn connect_trusting(
        &self,
        addr: SocketAddr,
        roots: PathBuf,
    ) -> moq_tokio::Result<moq_tokio::Connection> {
        let mut config = moq_tokio::connect::Config::default();
        config.tls.root = vec![roots];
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
    let mut server = Panel::new(mesh.clone(), "server").await;
    let mut client = Panel::new(mesh.clone(), "client").await;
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
        server = Panel::new(mesh.clone(), "server").await;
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
async fn listed_issuer_revocation_overrides_a_live_inbound_scope_update() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let current = Mesh::direct();
            let roots = format!("{}{}", old.root, current.root);
            let mut client = Panel::new(old.clone(), "client").await;
            let mut server = Panel::new(current, "server").await;
            client.snapshot["mesh_ca"] = json!(roots);
            server.snapshot["mesh_ca"] = json!(roots);
            let mut dialing = client.start(&["--dial", "127.0.0.1:0=tcp"]).await;

            // Only the client dials a reachable address. Its policy never changes
            // after connecting, so only the accepted lease can close the tunnel.
            let unused = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
            let client_leaf = client.certificate().await;
            let mut inbound = client.peer(&client_leaf);
            inbound["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
            inbound["dial"] = json!([]);
            server.snapshot["peers"] = json!([inbound]);
            let mut serving = server
                .start(&["--expose", &format!("tcp={}", echo_server().await)])
                .await;
            let server_leaf = server.certificate().await;
            client.snapshot["peers"] = json!([server.peer(&server_leaf)]);
            client.apply(&mut dialing).await;
            let ids = dialing.links(1).await;

            server.snapshot["peers"][0]["dial"] = json!(["tcp"]);
            server.apply(&mut serving).await;
            let mut tcp = traffic(&dialing, dialing.live.bound[0]).await;
            assert_eq!(ids, dialing.links(1).await);
            assert_eq!(
                dialing.live.cluster.peers().snapshot().peers[0].reconnects,
                0
            );

            // Both the unexpired leaf and its issuer remain listed. The wider
            // grant must not supersede revocation of the original TLS chain.
            server.snapshot["peers"][0]["dial"] = json!([""]);
            server.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            server.apply(&mut serving).await;
            let read = timeout(WAIT, tcp.read(&mut [0]))
                .await
                .expect("scope update kept a revoked issuer's tunnel alive");
            assert!(!matches!(read, Ok(n) if n > 0));
            assert!(client.connect(server.addr).await.is_err());
            dialing.stop().await;
            serving.stop().await;
        })
        .await;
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

#[tokio::test]
async fn relisting_an_expired_leaf_keeps_its_retired_issuer() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::RelistedCa))
        .await;
}

#[tokio::test]
async fn relisting_under_changed_issuer_set_keeps_original_issuer() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::ChangedIssuerSet))
        .await;
}

#[tokio::test]
async fn replayed_snapshot_preserves_retired_issuer_history() {
    tokio::task::LocalSet::new()
        .run_until(renewal(Revoke::ReplayedSnapshot))
        .await;
}

enum Revoke {
    Leaf,
    CurrentCa,
    RetiredCa,
    RelistedCa,
    ChangedIssuerSet,
    ReplayedSnapshot,
}

async fn renewal(revoke: Revoke) {
    let mesh = Mesh::direct();
    let original = mesh.root.clone();
    let replacement = Mesh::direct();
    let mut server = Panel::new(mesh.clone(), "server").await;
    let mut client = Panel::new(mesh.clone(), "client").await;
    let mut server_time = server.stepped();
    let mut client_time = client.stepped();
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

    serving.live.policy.assert_live_grant(expiry(&old_client));

    // Both peers rotate to a new signer while old handshakes are live.
    let roots = format!("{original}{}", replacement.root);
    server.snapshot["mesh_ca"] = json!(roots);
    client.snapshot["mesh_ca"] = json!(roots);
    server.authority.send_replace(replacement.clone());
    client.authority.send_replace(replacement.clone());
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    server_time.renew(&old_server).await;
    client_time.renew(&old_client).await;
    let new_server = server.certificate().await;
    let new_client = client.certificate().await;
    server.installed(&new_server).await;
    client.installed(&new_client).await;
    assert_ne!(new_server["hash"], old_server["hash"]);
    assert_ne!(new_client["hash"], old_client["hash"]);
    server.snapshot["peers"][0]["cert_hashes"] = json!([old_client, new_client]);
    client.snapshot["peers"][0]["cert_hashes"] = json!([old_server, new_server]);
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);

    // Both plans and the live leases must treat the unlisted leaves as
    // naturally expired, even though the sockets still run on host time.
    let after = expiry(&old_client).max(expiry(&old_server)) + Duration::from_secs(1);
    assert!(after < expiry(&new_client) && after < expiry(&new_server));
    server_time.advance(after);
    client_time.advance(after);
    server.snapshot["peers"][0]["cert_hashes"] = json!([new_client]);
    client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
    server.apply(&mut serving).await;
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);
    serving.live.policy.assert_live_grant(expiry(&new_client));
    // Fresh handshakes use the reloaded listener and client identities.
    let fresh = client.connect_renewed(server.addr, &new_server).await;
    // A retired authority has no effect on an established connection.
    if matches!(
        revoke,
        Revoke::RetiredCa
            | Revoke::RelistedCa
            | Revoke::ChangedIssuerSet
            | Revoke::ReplayedSnapshot
    ) {
        client.snapshot["mesh_ca"] = json!(replacement.root);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        // A fresh dial to a listener presenting the retired-CA old cert is rejected.
        let retired_listener = server.static_listener("old.pem", &new_client).await;
        assert!(
            client.connect(retired_listener.0).await.is_err(),
            "fresh dial accepted retired-CA certificate"
        );
        retired_listener.1.start();
        retired_listener.2.await.unwrap().unwrap();
    }
    if matches!(revoke, Revoke::RelistedCa) {
        let now = timestamp(client_time.at()).unix_timestamp();
        let relisted = json!({"hash": old_server["hash"], "expires": now + 3});
        client.snapshot["peers"][0]["cert_hashes"] = json!([relisted, new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        // Even while relisted with a later snapshot expiry, the expired/retired-CA
        // leaf cannot authorize a fresh dial.
        let retired_listener = server.static_listener("old.pem", &new_client).await;
        assert!(
            client.connect(retired_listener.0).await.is_err(),
            "fresh dial accepted relisted expired/retired-CA leaf"
        );
        retired_listener.1.start();
        retired_listener.2.await.unwrap().unwrap();
        client_time.advance(client_time.at() + Duration::from_secs(4));
        client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
    }
    if matches!(revoke, Revoke::ChangedIssuerSet) {
        // Rotate mesh_ca to a third CA C (completely disjoint from original CA A)
        // while relisting the expired leaf, then drop it again and revoke CA A.
        let third = Mesh::direct();
        let now = timestamp(client_time.at()).unix_timestamp();
        let relisted = json!({"hash": old_server["hash"], "expires": now + 3});
        client.snapshot["mesh_ca"] = json!(format!("{}{}", replacement.root, third.root));
        client.snapshot["peers"][0]["cert_hashes"] = json!([relisted, new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        client_time.advance(client_time.at() + Duration::from_secs(4));
        client.snapshot["mesh_ca"] = json!(replacement.root);
        client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
    }
    if matches!(revoke, Revoke::ReplayedSnapshot) {
        // Replay an older snapshot with [original, replacement] and old_server,
        // let it expire naturally, then replay an out-of-order snapshot with
        // [replacement] only still listing old_server, let it expire again,
        // and finally revoke original CA.
        let now = timestamp(client_time.at()).unix_timestamp();
        let replayed = json!({"hash": old_server["hash"], "expires": now + 1});
        client.snapshot["mesh_ca"] = json!(roots);
        client.snapshot["peers"][0]["cert_hashes"] = json!([replayed, new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        client_time.advance(client_time.at() + Duration::from_secs(2));
        client.snapshot["mesh_ca"] = json!(replacement.root);
        client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        let now2 = timestamp(client_time.at()).unix_timestamp();
        let replayed2 = json!({"hash": old_server["hash"], "expires": now2 + 1});
        client.snapshot["peers"][0]["cert_hashes"] = json!([replayed2, new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
        client_time.advance(client_time.at() + Duration::from_secs(2));
        client.snapshot["peers"][0]["cert_hashes"] = json!([new_server]);
        client.apply(&mut dialing).await;
        echo(&mut tcp).await;
    }
    client.snapshot["revoked_certs"] = json!(["aa".repeat(32)]);
    client.apply(&mut dialing).await;
    echo(&mut tcp).await;
    assert_eq!(ids, dialing.links(1).await);
    let hash = match revoke {
        Revoke::Leaf => old_server["hash"].clone(),
        Revoke::CurrentCa
        | Revoke::RetiredCa
        | Revoke::RelistedCa
        | Revoke::ChangedIssuerSet
        | Revoke::ReplayedSnapshot => json!(fingerprint(&original)),
    };
    client.snapshot["revoked_certs"] = json!([hash]);
    client.apply(&mut dialing).await;
    let mut b = [0];
    assert!(
        !matches!(timeout(WAIT,tcp.read(&mut b)).await.expect("revoked tunnel stayed up"),Ok(n) if n > 0)
    );
    assert!(fresh.connected());
    fresh.close().await.unwrap();
    // A fresh dial using the replacement identity still succeeds after revoking the old leaf/CA.
    let recovered = client.connect(server.addr).await.unwrap();
    assert!(recovered.connected());
    recovered.close().await.unwrap();
    if matches!(revoke, Revoke::Leaf) {
        // Check the original bytes at the planned instant, then exercise a
        // real handshake with the same key and issuer already past notAfter.
        let old = fs::read_to_string(server.path("old.pem")).unwrap();
        expired_at(&old, &original, server.addr.ip(), after);
        let key = KeyPair::from_pem(&fs::read_to_string(server.path("key.pem")).unwrap()).unwrap();
        let csr = CertificateParams::new([server.addr.ip().to_string()])
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let expired = mesh.sign(
            CertificateSigningRequestParams::from_pem(&csr).unwrap(),
            OffsetDateTime::now_utc() - Duration::from_secs(1),
        );
        fs::write(
            server.path("expired.pem"),
            expired["certPem"].as_str().unwrap(),
        )
        .unwrap();
        let expired = server.static_listener("expired.pem", &new_client).await;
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
            // Without a cluster listener the static node dials from its public
            // socket. macOS rejects loopback-to-LAN UDP sends.
            listen: Some(SocketAddr::new(self.addr.ip(), 0).to_string()),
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
    let mut client = Panel::new(mesh.clone(), "client").await;
    client.snapshot["kixel"] = json!(false);
    let mut dialing = client.start(&[]).await;
    let client_cert = client.certificate().await;
    let mut server = Panel::new(mesh, "server").await;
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
    let mut server = Panel::new(mesh.clone(), "server").await;
    let mut client = Panel::new(mesh, "client").await;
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
    let mut server = Panel::new(mesh.clone(), "server").await;
    let mut client = Panel::new(mesh, "client").await;
    let mut steps = client.stepped();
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
    let serial = client.serial();
    client.snapshot["revoked_certs"] = json!([server_cert["hash"]]);
    let mut reconnect = None;
    if matches!(interruption, Interruption::Invalid) {
        reconnect = Some(invalid_updates(&mut client, server.addr, &mut steps).await);
        steps.renew(&client_cert).await;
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
        let codes = [402, 404, 409, 307];
        status.set(codes);
        if stream {
            client.events.send_replace(json!("{")); // force a reconnect
            reconnect = Some(steps.reconnect(delay).await);
            delay *= backoff.multiplier;
        } else {
            steps.renew(&client_cert).await;
        }
        let mut retry = None;
        for code in codes {
            if let Some(wake) = reconnect.take().or(retry.take()) {
                wake.send(()).unwrap();
            }
            assert_eq!(
                timeout(WAIT, client.refusals.recv()).await.unwrap(),
                Some(code)
            );
            // Wait for the node to process this response and arm its next
            // backoff before inspecting the identity or sending traffic.
            if stream {
                reconnect = Some(steps.reconnect(delay).await);
            } else {
                retry = Some(steps.retry(delay).await);
            }
            delay *= backoff.multiplier;
            assert_eq!(serial, client.serial());
            assert_eq!(identity, fs::read(client.path("identity.json")).unwrap());
            assert_eq!(ids, dialing.links(1).await);
            echo(&mut tcp).await;
            echo(&mut TcpStream::connect(dialing.live.bound[0]).await.unwrap()).await;
        }
        status.set([200]);
        if let Some(wake) = retry {
            wake.send(()).unwrap();
        }
    }
    if !matches!(interruption, Interruption::Stream) {
        // A broken stream does not block renewal. A refused CSR is retried.
        let renewed = client.certificate().await;
        assert_ne!(renewed["hash"], client_cert["hash"]);
        client.installed(&renewed).await;
        assert_ne!(serial, client.serial());
    }
    assert_eq!(cached, fs::read(client.path("snapshot.json")).unwrap());
    assert_eq!(ca, fs::read(client.path("ca.pem")).unwrap());
    assert!(dialing.rx.try_recv().is_err());
    assert_eq!(ids, dialing.links(1).await);
    echo(&mut tcp).await;
    echo(&mut TcpStream::connect(dialing.live.bound[0]).await.unwrap()).await;
    client.events.send_replace(client.snapshot.clone());
    if let Some(wake) = reconnect {
        wake.send(()).unwrap();
    }
    dialing.live = observe(&mut dialing.task, &mut dialing.rx).await;
    dialing.links(0).await;
    assert!(!matches!(timeout(WAIT, tcp.read(&mut [0])).await.unwrap(), Ok(n) if n > 0));
    let saved: Value =
        serde_json::from_slice(&fs::read(client.path("snapshot.json")).unwrap()).unwrap();
    assert_eq!(saved["revoked_certs"], client.snapshot["revoked_certs"]);
    dialing.stop().await;
    serving.stop().await;
}

async fn invalid_updates(client: &mut Panel, server: SocketAddr, steps: &mut Steps) -> Wake {
    let mut invalid = client.snapshot.clone();
    invalid["kixel"] = json!(false);
    invalid["mesh_ca"] = json!(Mesh::direct().root);
    invalid["peers"][0]["url"] = json!(format!("https://{server}//.cluster/bad"));
    client.events.send_replace(invalid);
    let retry = moq_net::reconnect::Backoff::default();
    for n in 0..3 {
        steps
            .reconnect(retry.initial * retry.multiplier.pow(n))
            .await
            .send(())
            .unwrap();
        client.stream_started().await;
        client.events.send_replace(json!("{"));
    }
    steps
        .reconnect(retry.initial * retry.multiplier.pow(3))
        .await
}

#[tokio::test]
async fn a_new_issuer_between_enrollment_and_startup_requires_a_fresh_leaf() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut panel = Panel::new(old.clone(), "server").await;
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
    let mut server = Panel::new(old.clone(), "server").await;
    let mut client = Panel::new(old.clone(), "client").await;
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
            let mut server = Panel::new(mesh.clone(), "server").await;
            let mut client = Panel::new(mesh, "client").await;
            let mut steps = server.stepped();
            let dialing = client.start(&[]).await;
            let cert = client.certificate().await;
            server.snapshot["peers"] = json!([client.peer(&cert)]);
            let serving = server.start(&[]).await;
            let old = server.certificate().await;
            server.attempted().await;
            let inbound = client.connect(server.addr).await.unwrap();
            let cached = fs::read(server.path("identity.json")).unwrap();
            server.corrupt_csr.store(true, Ordering::SeqCst);
            steps.renew(&old).await;
            server.attempted().await;
            let bad = server.certificate().await;
            assert_eq!(bad["hash"], "00".repeat(32));
            let retry = moq_net::reconnect::Backoff::default();
            steps.retry(retry.initial).await.send(()).unwrap();
            server.attempted().await;
            server.certificate().await;
            let wake = steps.retry(retry.initial * retry.multiplier).await;
            assert_eq!(cached, fs::read(server.path("identity.json")).unwrap());
            assert_eq!(
                fingerprint(&fs::read_to_string(server.path("leaf.pem")).unwrap()),
                old["hash"]
            );
            server.corrupt_csr.store(false, Ordering::SeqCst);
            wake.send(()).unwrap();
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
                let mut panel = Panel::new(Mesh::direct(), "server").await;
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
                let panel = Panel::new(Mesh::direct(), "server").await;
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
    let mut server = Panel::new(mesh.clone(), "server").await;
    let mut client = Panel::new(mesh, "client").await;
    let mut steps = server.stepped();
    let dialing = client.start(&[]).await;
    let cert = client.certificate().await;
    let mut peer = client.peer(&cert);
    // Put the grant deadline between the server's half-life CSR and expiry.
    let deadline = timestamp(steps.at() + LIFETIME * 3 / 4);
    peer["cert_hashes"][0]["expires"] = json!(deadline.unix_timestamp());
    server.snapshot["peers"] = json!([peer]);
    let serving = server.start(&[]).await;
    server.stream_started().await;
    let leaf = server.certificate().await;
    let link = client.connect(server.addr).await.unwrap();
    let mut invalid = server.snapshot.clone();
    invalid["peers"][0]["cert_hashes"] = json!([cert]);
    invalid["id"] = json!("another");
    if refusals {
        server.status.set([409]);
        server.stream_status.set([404]);
    }
    server.events.send_replace(invalid);
    let backoff = moq_net::reconnect::Backoff::default();
    steps.reconnect(backoff.initial).await.send(()).unwrap();
    if refusals {
        assert_eq!(
            timeout(WAIT, server.refusals.recv()).await.unwrap(),
            Some(404)
        );
        steps.renew(&leaf).await;
        assert_eq!(
            timeout(WAIT, server.refusals.recv()).await.unwrap(),
            Some(409)
        );
    } else {
        server.stream_started().await;
    }
    // Both requests have been processed. Hold the retries through expiry.
    let _stream = steps.reconnect(backoff.initial * backoff.multiplier).await;
    let _csr = if refusals {
        Some(steps.retry(backoff.initial).await)
    } else {
        None
    };
    let deadline = Wall::from_unix_secs(deadline.unix_timestamp().try_into().unwrap());
    assert!(steps.at() < deadline && deadline < expiry(&leaf));
    assert!(link.connected());
    // Leave one initial backoff on the real relay timer. No further
    // panel input or test wake can end the lease during this interval.
    steps.advance(deadline - backoff.initial);
    let projected = serving.live.policy.project_grant(steps.at(), deadline);
    let _ = timeout(WAIT, link.closed())
        .await
        .expect("invalid grant extension");
    assert!(Wall::now() >= projected, "lease closed before expiry");
    assert!(client.connect(server.addr).await.is_err());
    serving.stop().await;
    dialing.stop().await;
}

#[tokio::test]
async fn invalid_boot_needs_cache() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let panel = Panel::new(Mesh::direct(), "server").await;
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
    let mut panel = Panel::new(mesh.clone(), name).await;
    let key = KeyPair::generate().unwrap();
    // Replies to a cluster socket must also originate on the LAN. Use
    // that same IP for the certificate SAN and the verified client URL.
    let bind = SocketAddr::new(panel.addr.ip(), 0);
    let csr = CertificateParams::new([bind.ip().to_string()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let cert = mesh.sign(
        CertificateSigningRequestParams::from_pem(&csr).unwrap(),
        OffsetDateTime::now_utc() + LIFETIME,
    );
    let root = panel.dir.path();
    fs::write(root.join("public.pem"), cert["certPem"].as_str().unwrap()).unwrap();
    fs::write(root.join("public.key"), key.serialize_pem()).unwrap();
    fs::write(
        root.join("node.toml"),
        format!(
            "[listen]\nbind='{bind}'\n[listen.tls]\ncert={:?}\nkey={:?}\n",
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

fn public_url(addr: SocketAddr, root: &str) -> String {
    format!("https://{addr}/{root}")
}

fn upstream_entry(node: &Node, jwt: &str) -> Value {
    json!({"url":public_url(node.live.public, "project"),"root":"project","token":jwt,"dial":[],"accept":[]})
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
    let mut edge = Panel::new(mesh, "edge").await;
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
    let connect = |addr: SocketAddr| {
        let url: url::Url = public_url(addr, "project").parse().unwrap();
        config
            .clone()
            .init(Default::default())
            .unwrap()
            .with_reconnect(false)
            .with_credentials(vec![token(&signing, "viewer").parse().unwrap()])
            .connect(url)
    };
    connect(a.live.public)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    a_panel.snapshot["auth_keys"] = json!([]);
    let mut a = a;
    a_panel.apply(&mut a).await;
    assert!(connect(a.live.public).await.is_err());
    node.stop().await;
    // With two-phase shutdown, new external clients are refused immediately
    // while the old generation drains, then admitted once the rebuild starts.
    let mut shutdown = a.live.shutdown.clone();
    let guard = shutdown.serve();
    a_panel.snapshot["kixel"] = json!(true);
    a_panel.snapshot["auth_keys"] = json!([signing.verifying().unwrap().to_jwk()]);
    a_panel.events.send_replace(a_panel.snapshot.clone());
    timeout(WAIT, shutdown.started()).await.unwrap();
    assert!(
        timeout(WAIT, connect(a.live.public))
            .await
            .unwrap()
            .is_err(),
        "draining generation must refuse new external clients immediately"
    );
    drop(guard);
    a.live = observe(&mut a.task, &mut a.rx).await;
    let viewer = timeout(WAIT, connect(a.live.public))
        .await
        .unwrap()
        .unwrap();
    drop(viewer);
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn a_local_startup_error_cannot_undo_panel_revocations() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::new();
            let mut client = Panel::new(mesh.clone(), "client").await;
            let mut server = Panel::new(mesh, "server").await;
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
    let mut client = Panel::new(mesh.clone(), "client").await;
    let mut server = Panel::new(mesh, "server").await;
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
    let mut panel = Panel::new(Mesh::new(), "edge").await;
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
    let panel = Panel::new(Mesh::new(), "node").await;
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

#[tokio::test]
async fn revoked_ca_in_mesh_ca_cannot_authorize_fresh_dial_or_renewal() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut server = Panel::new(old.clone(), "server").await;
            let mut client = Panel::new(old.clone(), "client").await;
            let mut steps = client.stepped();
            let mut dialing = client.start(&[]).await;
            let old_client = client.certificate().await;
            client.attempted().await;
            let (_, scheduled) = steps.scheduled(&old_client).await;
            // Only the dialer's trust changes. Install both issuers before
            // binding so the positive control never races a listener reload.
            let both = format!("{}{}", old.root, new.root);
            server.snapshot["mesh_ca"] = json!(both);
            server.snapshot["peers"] = json!([client.peer(&old_client)]);
            let mut serving = server.start(&[]).await;
            let old_server = server.certificate().await;
            client.snapshot["peers"] = json!([server.peer(&old_server)]);
            client.apply(&mut dialing).await;
            dialing.links(1).await;

            // Keep BOTH old and new CAs in mesh_ca while revoking old CA.
            // active_mesh_ca must strip old CA from ca.pem and roots so neither
            // a fresh dial nor renewal can accept certs signed by the revoked CA.
            client.snapshot["mesh_ca"] = json!(both);
            client.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            // Even if old_server stays listed in cert_hashes, ca.pem no longer trusts old CA.
            client.apply(&mut dialing).await;
            dialing.links(0).await;
            // Renewal wakes because client's own cert was signed by revoked old CA,
            // and rejects CSR responses still signed by old CA until authority rotates.
            client.attempted().await;
            assert!(
                scheduled.is_closed(),
                "revocation did not interrupt renewal"
            );
            client.certificate().await;
            let backoff = moq_net::reconnect::Backoff::default();
            steps.retry(backoff.initial).await.send(()).unwrap();
            client.attempted().await;
            client.certificate().await;
            let retry = steps.retry(backoff.initial * backoff.multiplier).await;
            assert_eq!(
                fingerprint(&fs::read_to_string(client.path("leaf.pem")).unwrap()),
                old_client["hash"]
            );
            // ca.pem must NOT contain the revoked CA.
            let ca_pem = fs::read_to_string(client.path("ca.pem")).unwrap();
            let ca_hashes = moq_tokio::tls::Certificates::from_pem(ca_pem.as_bytes())
                .unwrap()
                .fingerprints();
            assert_eq!(ca_hashes, vec![fingerprint(&new.root)]);
            // Now rotate CSR authority to unrevoked new CA: renewal succeeds.
            client.authority.send_replace(new.clone());
            retry.send(()).unwrap();
            let fresh_client = client.certificate().await;
            client.installed(&fresh_client).await;
            // The same server accepts the new client if the dialer trusts
            // both roots. Only the dialer's trust differs below.
            server.snapshot["peers"] = json!([client.peer(&fresh_client)]);
            server.apply(&mut serving).await;
            let positive = client
                .connect_trusting(server.addr, server.path("ca.pem"))
                .await
                .unwrap();
            positive.close().await.unwrap();
            // A fresh dial to server (still presenting unexpired old_server signed by revoked old CA)
            // MUST fail because ca.pem excluded revoked old CA.
            assert!(
                client.connect(server.addr).await.is_err(),
                "fresh dial accepted unexpired cert signed by revoked CA"
            );
            dialing.stop().await;
            serving.stop().await;
        })
        .await;
}

#[tokio::test]
async fn snapshot_plan_carries_now_for_dials_apply_and_handles_clock_rollback() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let ca_a = Mesh::direct();
            let ca_b = Mesh::direct();
            let mut server = Panel::new(ca_a.clone(), "server").await;
            let mut client = Panel::new(ca_a.clone(), "client").await;
            let dialing = client.start(&[]).await;
            let old_client = client.certificate().await;
            server.snapshot["peers"] = json!([client.peer(&old_client)]);
            let serving = server.start(&[]).await;
            let old_server = server.certificate().await;

            // Use a real cluster + Dials::apply driven with explicit plan_at timestamps
            // to exercise NTP backward steps and clock rollback deterministically.
            let cluster = dialing.live.cluster.clone();
            let mut dials = Dials::default();
            let mut snap = client.snapshot.clone();
            let expiry_secs = old_server["expires"].as_u64().unwrap();
            let t_before = kio::clock::Wall::UNIX_EPOCH + Duration::from_secs(expiry_secs - 10);
            let t_after = kio::clock::Wall::UNIX_EPOCH + Duration::from_secs(expiry_secs + 10);
            let fresh_hash = "bb".repeat(32);
            let fresh_cert = json!({"hash": fresh_hash, "expires": expiry_secs + 3600});

            // 1. Connect under CA A with old_server.
            snap["peers"] = json!([server.peer(&old_server)]);
            let parsed: Snapshot = serde_json::from_value(snap.clone()).unwrap();
            dials
                .apply(&cluster, parsed.plan_at("client", t_before).unwrap())
                .await
                .unwrap();
            let ids = dialing.links(1).await;

            // 2. Rotate to [CA A, CA B] with [old_server, fresh_cert], then plan at t_after
            // while host wall clock is still BEFORE expiry_secs (simulating NTP backward step
            // between Snapshot::plan and Dials::apply). Because Dials::apply uses plan.now
            // instead of re-reading Wall::now(), the live session stays up!
            snap["mesh_ca"] = json!(format!("{}{}", ca_a.root, ca_b.root));
            snap["peers"][0]["cert_hashes"] = json!([old_server, fresh_cert]);
            let parsed: Snapshot = serde_json::from_value(snap.clone()).unwrap();
            dials
                .apply(&cluster, parsed.plan_at("client", t_before).unwrap())
                .await
                .unwrap();
            assert_eq!(ids, dialing.links(1).await);

            // Drop old_server at t_after (natural expiry), even though host clock < expiry_secs.
            snap["mesh_ca"] = json!(ca_b.root);
            snap["peers"][0]["cert_hashes"] = json!([fresh_cert]);
            let parsed: Snapshot = serde_json::from_value(snap.clone()).unwrap();
            dials
                .apply(&cluster, parsed.plan_at("client", t_after).unwrap())
                .await
                .unwrap();
            assert_eq!(ids, dialing.links(1).await);

            // 3. Clock rollback: wall clock steps BACK to t_before while panel still lists
            // old_server under retired CA B, then advances back to t_after and revokes CA A.
            snap["peers"][0]["cert_hashes"] = json!([old_server, fresh_cert]);
            let parsed: Snapshot = serde_json::from_value(snap.clone()).unwrap();
            dials
                .apply(&cluster, parsed.plan_at("client", t_before).unwrap())
                .await
                .unwrap();
            assert_eq!(ids, dialing.links(1).await);

            snap["peers"][0]["cert_hashes"] = json!([fresh_cert]);
            snap["revoked_certs"] = json!([fingerprint(&ca_a.root)]);
            let parsed: Snapshot = serde_json::from_value(snap.clone()).unwrap();
            dials
                .apply(&cluster, parsed.plan_at("client", t_after).unwrap())
                .await
                .unwrap();
            dialing.links(0).await;

            // Clear dials before stopping node.
            drop(dials);
            dialing.stop().await;
            serving.stop().await;
        })
        .await;
}

#[tokio::test]
async fn pending_handshake_keeps_the_retired_issuer_until_revocation() {
    tokio::task::LocalSet::new().run_until(async {
        let old = Mesh::direct();
        let new = Mesh::direct();
        let mut server = Panel::new(old.clone(), "server").await;
        let mut client = Panel::new(old.clone(), "client").await;
        let dialing = client.start(&[]).await;
        let client_leaf = client.certificate().await;
        server.snapshot["peers"] = json!([client.peer(&client_leaf)]);
        let serving = server.start(&[]).await;
        let leaf = server.certificate().await;
        let expires = Wall::from_unix_secs(leaf["expires"].as_u64().unwrap());
        let mut data = client.snapshot.clone();
        data["peers"] = json!([server.peer(&leaf)]);
        let plan = |data: &Value, now| {
            serde_json::from_value::<Snapshot>(data.clone()).unwrap().plan_at("client", now).unwrap()
        };
        let cluster = &dialing.live.cluster;
        let mut dials = Dials::default();
        let before = Wall::now();
        // Apply both plans on this executor turn, before the relay can
        // report a session. Its dial TLS still uses the first plan's roots.
        dials.apply(cluster, plan(&data, before)).await.unwrap();
        assert!(cluster.peers().snapshot().peers.iter().all(|p| p.connections.is_empty()));
        data["mesh_ca"] = json!(new.root);
        dials.apply(cluster, plan(&data, before)).await.unwrap();
        let ids = dialing.links(1).await;
        data["peers"][0]["cert_hashes"] = json!([{"hash": "ab".repeat(32), "expires": leaf["expires"].as_u64().unwrap()+3600}]);
        dials.apply(cluster, plan(&data, expires)).await.unwrap();
        assert_eq!(dialing.links(1).await, ids);
        data["revoked_certs"] = json!([fingerprint(&old.root)]);
        dials.apply(cluster, plan(&data, expires)).await.unwrap();
        dialing.links(0).await;
        drop(dials);
        dialing.stop().await;
        serving.stop().await;
    }).await;
}

#[tokio::test]
async fn failed_persistence_withdraws_the_revoked_tunnel_before_drain() {
    tokio::task::LocalSet::new().run_until(async {
        let mesh = Mesh::direct();
        let mut client = Panel::new(mesh.clone(), "client").await;
        client.slow_drain();
        let mut server = Panel::new(mesh, "server").await;
        let mut dialing = client.start(&["--dial", "127.0.0.1:0=tcp"]).await;
        let client_leaf = client.certificate().await;
        let mut peer = client.peer(&client_leaf);
        let unused = UdpSocket::bind((client.addr.ip(), 0)).unwrap();
        peer["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
        server.snapshot["peers"] = json!([peer]);
        let serving = server.start(&["--expose", &format!("tcp={}", echo_server().await)]).await;
        let leaf = server.certificate().await;
        client.snapshot["peers"] = json!([server.peer(&leaf)]);
        client.apply(&mut dialing).await;
        dialing.links(1).await;
        let mut tcp = traffic(&dialing, dialing.live.bound[0]).await;
        let inbound = server.connect(client.addr).await.unwrap();
        // Keep the retiring relay observable. A stopped relay would also
        // close TCP if the revocation had never taken effect.
        let mut shutdown = dialing.live.shutdown.clone();
        let guard = shutdown.serve();
        fs::remove_file(client.path("snapshot.json")).unwrap();
        fs::create_dir(client.path("snapshot.json")).unwrap();
        client.snapshot["revoked_certs"] = json!([leaf["hash"]]);
        client.events.send(client.snapshot.clone()).unwrap();
        timeout(WAIT, shutdown.started()).await.unwrap();
        assert!(dialing.live.cluster.peers().snapshot().peers.is_empty());
        let _ = timeout(WAIT, inbound.closed()).await.expect("old lease survived failed write");
        assert!(!matches!(timeout(WAIT, tcp.read(&mut [0])).await.expect("revoked tunnel survived failed write"), Ok(n) if n > 0));
        drop(guard);
        let err = timeout(WAIT, dialing.task).await.unwrap().unwrap().unwrap_err();
        assert!(err.is::<tempfile::PersistError>(), "{err:#}");
        serving.stop().await;
    }).await;
}

#[tokio::test]
async fn undialable_update_cannot_restore_a_revoked_leaf_offline() {
    tokio::task::LocalSet::new()
        .run_until(offline_withdrawal(Withdrawal::Revoke))
        .await;
}

#[tokio::test]
async fn undialable_rebuild_cannot_restore_a_removed_peer_offline() {
    tokio::task::LocalSet::new()
        .run_until(offline_withdrawal(Withdrawal::Remove))
        .await;
}

#[tokio::test]
async fn undialable_startup_cannot_restore_a_removed_key_offline() {
    tokio::task::LocalSet::new()
        .run_until(offline_withdrawal(Withdrawal::Key))
        .await;
}

enum Withdrawal {
    Revoke,
    Remove,
    Key,
}

async fn offline_withdrawal(change: Withdrawal) {
    let mesh = Mesh::direct();
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let replacement = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let mut panel = public(&mesh, "edge", &signing).await;
    panel.slow_drain();
    let path = panel.dir.path().join("node.toml");
    let config = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        format!("{config}\n[connect.websocket]\nenabled = false\n"),
    )
    .unwrap();
    let (_upstream_panel, upstream) = upstream(&mesh, "upstream", &signing).await;
    panel.snapshot["upstreams"] = json!([upstream_entry(&upstream, &token(&signing, "kept"))]);
    let mut kept = Panel::new(mesh.clone(), "kept").await;
    let mut lost = Panel::new(mesh, "lost").await;
    let a = kept.start(&[]).await;
    let b = lost.start(&[]).await;
    let allowed = kept.certificate().await;
    let withdrawn = lost.certificate().await;
    panel.snapshot["peers"] = json!([kept.peer(&allowed), lost.peer(&withdrawn)]);
    let node = panel.start(&[]).await;
    node.links(1).await;
    let viewer = |addr: SocketAddr, key: &moq_auth::SigningKey| {
        let mut config = moq_tokio::connect::Config::default();
        config.tls.root = vec![kept.path("ca.pem")];
        let url: url::Url = public_url(addr, "project").parse().unwrap();
        config
            .init(Default::default())
            .unwrap()
            .with_reconnect(false)
            .with_credentials(vec![token(key, "viewer").parse().unwrap()])
            .connect(url)
    };
    // Every credential under test succeeds on this listener before the change.
    kept.connect(panel.addr)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    lost.connect(panel.addr)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    viewer(node.live.public, &signing)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();

    // Deliver the removal while the old generation is draining, before
    // the next one can bind. Neither generation may restore the old policy.
    let draining = if matches!(change, Withdrawal::Remove) {
        let mut shutdown = node.live.shutdown.clone();
        let guard = shutdown.serve();
        panel.snapshot["kixel"] = json!(false);
        panel.events.send(panel.snapshot.clone()).unwrap();
        timeout(WAIT, shutdown.started()).await.unwrap();
        Some(guard)
    } else {
        None
    };
    let undialable = json!({
        "url":"wss://localhost/project", "root":"project", "token": token(&signing, "edge")
    });
    panel.snapshot["upstreams"]
        .as_array_mut()
        .unwrap()
        .push(undialable);
    let task = match change {
        Withdrawal::Revoke => {
            panel.snapshot["revoked_certs"] = json!([withdrawn["hash"]]);
            panel.events.send(panel.snapshot.clone()).unwrap();
            node.task
        }
        Withdrawal::Remove => {
            panel.snapshot["peers"] = json!([kept.peer(&allowed)]);
            panel.events.send(panel.snapshot.clone()).unwrap();
            timeout(WAIT, async {
                loop {
                    let cached: Value =
                        serde_json::from_slice(&fs::read(panel.path("snapshot.json")).unwrap())
                            .unwrap();
                    if cached["peers"].as_array().unwrap().len() == 1 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("peer removal was not committed during drain");
            drop(draining);
            node.task
        }
        Withdrawal::Key => {
            node.stop().await;
            panel.snapshot["auth_keys"] = json!([replacement.verifying().unwrap().to_jwk()]);
            panel.events.send_replace(panel.snapshot.clone());
            panel.launch(&[]).0
        }
    };
    let err = timeout(WAIT, task).await.unwrap().unwrap().unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<moq_tokio::Error>(),
            Some(moq_tokio::Error::Undialable { .. })
        ),
        "{err:#}"
    );

    panel.server.abort();
    let _ = (&mut panel.server).await;
    let offline = panel.start(&[]).await;
    offline.links(1).await;
    kept.connect(panel.addr)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    match change {
        Withdrawal::Revoke | Withdrawal::Remove => {
            assert!(
                lost.connect(panel.addr).await.is_err(),
                "withdrawn peer reconnected"
            );
        }
        Withdrawal::Key => {
            let addr = offline.live.public;
            assert!(
                viewer(addr, &signing).await.is_err(),
                "removed key still authorizes clients"
            );
            viewer(addr, &replacement)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
        }
    }
    offline.stop().await;
    a.stop().await;
    b.stop().await;
    upstream.stop().await;
}

#[tokio::test]
async fn roots_notifies_renewal_only_after_snapshot_and_ca_are_on_disk() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut panel = Panel::new(old.clone(), "server").await;
            let mut node = panel.start(&[]).await;
            panel.attempted().await;
            panel.certificate().await;

            panel.authority.send_replace(new.clone());
            panel.snapshot["mesh_ca"] = json!(new.root);
            panel.apply(&mut node).await;
            // The moment the renewal CSR hits the panel, snapshot.json and ca.pem
            // must already be durable on disk with the new mesh_ca.
            panel.attempted().await;
            let saved: Value =
                serde_json::from_slice(&fs::read(panel.path("snapshot.json")).unwrap()).unwrap();
            assert_eq!(saved["mesh_ca"], json!(new.root));
            assert_eq!(fs::read_to_string(panel.path("ca.pem")).unwrap(), new.root);
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;

            // If persisting snapshot.json fails, serve() must abort without
            // notifying renewal to enroll against the unwritten mesh_ca.
            let third = Mesh::direct();
            panel.authority.send_replace(third.clone());
            fs::remove_file(panel.path("snapshot.json")).unwrap();
            fs::create_dir(panel.path("snapshot.json")).unwrap();
            panel.snapshot["mesh_ca"] = json!(third.root);
            panel.events.send(panel.snapshot.clone()).unwrap();
            let err = timeout(WAIT, node.task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(
                err.downcast_ref::<tempfile::PersistError>().is_some(),
                "{err:#}"
            );
            assert_eq!(
                *node.live.roots.borrow(),
                new.root,
                "published unwritten roots"
            );
            assert!(panel.attempts.try_recv().is_err());
            fs::remove_dir(panel.path("snapshot.json")).unwrap();
        })
        .await;
}

#[tokio::test]
async fn sse_eof_reconnects_rfc9110_content_type_and_oversize_csr() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::direct();
            let addr = address();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = "/v1/projects/project/sites/site/nodes/edge%2D1";
            let url = format!("http://{}{base}", listener.local_addr().unwrap());
            let decoded_id = "edge-1";
            let snapshot_v1 = json!({
                "id": decoded_id,
                "mesh_ca": mesh.root,
                "auth_keys": [],
                "kixel": false,
                "upstreams": [],
                "peers": [],
                "revoked_certs": []
            });
            let mut snapshot_v2 = snapshot_v1.clone();
            snapshot_v2["revoked_certs"] = json!(["aa".repeat(32)]);

            let stream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hits_clone = stream_hits.clone();
            let oversize_csr = Arc::new(AtomicBool::new(false));
            let oversize_clone = oversize_csr.clone();
            let mesh_clone = mesh.clone();
            let v1_clone = snapshot_v1.clone();
            let v2_clone = snapshot_v2.clone();
            let app = Router::new()
                .route(
                    "/v1/projects/project/sites/site/nodes/{node}/csr",
                    post(
                        move |axum::extract::Path(node): axum::extract::Path<String>,
                              Json(body): Json<Value>| {
                            let mesh = mesh_clone.clone();
                            let oversize = oversize_clone.clone();
                            async move {
                                assert_eq!(node, decoded_id);
                                if oversize.load(Ordering::SeqCst) {
                                    let huge = "x".repeat(api::MAX_DOCUMENT + 1);
                                    return axum::response::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/json")
                                        .body(axum::body::Body::from(huge))
                                        .unwrap();
                                }
                                let csr = CertificateSigningRequestParams::from_pem(
                                    body["csrPem"].as_str().unwrap(),
                                )
                                .unwrap();
                                let body = serde_json::to_vec(&mesh.sign(csr, OffsetDateTime::now_utc() + LIFETIME)).unwrap();
                                axum::response::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(axum::body::Body::from(body))
                                    .unwrap()
                            }
                        },
                    ),
                )
                .route(
                    "/v1/projects/project/sites/site/nodes/{node}/stream",
                    get(move |axum::extract::Path(node): axum::extract::Path<String>| {
                        let hits = hits_clone.fetch_add(1, Ordering::SeqCst);
                        let v1 = v1_clone.clone();
                        let v2 = v2_clone.clone();
                        async move {
                            assert_eq!(node, decoded_id);
                            // First connection sends v1 and immediately hits EOF.
                            // Second connection uses RFC 9110 mixed-case Content-Type with OWS
                            // and sends two events packed into one body chunk, then stays open.
                            if hits == 0 {
                                let body = format!("event: snapshot\ndata: {v1}\n\n");
                                axum::response::Response::builder()
                                    .status(200)
                                    .header("content-type", " Text/Event-Stream ; charset=utf-8")
                                    .body(axum::body::Body::from(body))
                                    .unwrap()
                            } else {
                                let body = format!(
                                    "event: snapshot\ndata: {v1}\n\nevent: snapshot\ndata: {v2}\n\n"
                                );
                                let stream = futures_util::stream::once(async move {
                                    Ok::<_, Infallible>(axum::body::Bytes::from(body))
                                })
                                .chain(futures_util::stream::pending());
                                axum::response::Response::builder()
                                    .status(200)
                                    .header("content-type", "TEXT/EVENT-STREAM; charset=UTF-8")
                                    .body(axum::body::Body::from_stream(stream))
                                    .unwrap()
                            }
                        }
                    }),
                );
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            use futures_util::StreamExt;

            // Verify oversize CSR response is classified as OversizeResponse (not cert failure).
            let api_client = Api::new(&url, TOKEN.into()).unwrap();
            assert_eq!(api_client.id, decoded_id);
            let dir = tempfile::tempdir().unwrap();
            let state = State::open(dir.path().join("state"), addr, Arc::new(lan::System)).unwrap();
            let csr = state.csr(addr.ip()).unwrap();
            oversize_csr.store(true, Ordering::SeqCst);
            let err = api_client.enroll(&csr).await.err().unwrap();
            assert!(
                err.is::<api::OversizeResponse>(),
                "expected OversizeResponse, got {err:?}"
            );
            oversize_csr.store(false, Ordering::SeqCst);

            // Verify full node startup with percent-encoded URL, RFC 9110 Content-Type,
            // unexpected SSE EOF, and automatic reconnect applying v2.
            fs::write(dir.path().join("control.token"), format!("{TOKEN}\n")).unwrap();
            fs::write(
                dir.path().join("node.toml"),
                "[listen]\nbind='127.0.0.1:0'\n[listen.tls]\ngenerate=['localhost']\n",
            )
            .unwrap();
            let cli = crate::test::parse([
                "--control".into(),
                url.into(),
                "--control-token-file".into(),
                dir.path().join("control.token").into_os_string(),
                "--config".into(),
                dir.path().join("node.toml").into_os_string(),
                "--cluster-listen".into(),
                addr.to_string().into(),
            ]);
            let mut control = Control::new(
                cli.control.as_ref().unwrap(),
                cli.control_token_file.as_deref(),
            )
            .unwrap();
            control.dir = dir.path().join("node-state");
            let (tx, mut rx) = mpsc::unbounded_channel();
            control.api.observed = Some(tx);
            let config = crate::test::resolve(cli);
            let mut task = tokio::task::spawn_local(control.run(config));
            let live = observe(&mut task, &mut rx).await;
            // After EOF on first stream, node reconnects and applies snapshot_v2.
            timeout(WAIT, async {
                loop {
                    if let Ok(bytes) = fs::read(dir.path().join("node-state/snapshot.json"))
                        && let Ok(saved) = serde_json::from_slice::<Value>(&bytes)
                        && saved["revoked_certs"] == snapshot_v2["revoked_certs"]
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("node did not recover from SSE EOF and apply v2");
            assert!(stream_hits.load(Ordering::SeqCst) >= 2);
            live.trigger.start();
            timeout(WAIT, task).await.unwrap().unwrap().unwrap();
            server.abort();
        })
        .await;
}

#[tokio::test]
async fn suspend_safe_renewal_and_offline_startup_backoff() {
    tokio::task::LocalSet::new()
        .run_until(async {
            // 1. Offline startup waits at least initial backoff before first renewal /csr.
            let mut panel = Panel::new(Mesh::direct(), "server").await;
            panel.start(&[]).await.stop().await;
            panel.attempted().await;
            panel.certificate().await;
            // Force offline startup via 503 on initial enroll, then flip to 200 right away.
            panel.status.set([503, 200]);
            let node = panel.start(&[]).await;
            let first_failed = panel.attempted().await;
            let offline_renew = panel.attempted().await;
            assert!(
                offline_renew.saturating_duration_since(first_failed) >= api::backoff(None),
                "offline startup renewal did not use initial backoff"
            );
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            node.stop().await;

            // 2. Suspend-safe renewal: with an explicit (non-wildcard) IP and no
            // polling loop, a wall-clock renew_at in the past triggers immediate
            // renewal, and a near-future wall-clock renew_at wakes at the deadline.
            let mut panel = Panel::new(Mesh::direct(), "suspend").await;
            panel.start(&[]).await.stop().await;
            panel.attempted().await;
            panel.certificate().await;
            let api_client = Api::new(&panel.url, TOKEN.into()).unwrap();
            let state = State::open(panel.path(""), panel.bind, panel.detector.clone()).unwrap();
            let cached = state.cached().unwrap();
            let (_tx, rx) = watch::channel(panel.snapshot["mesh_ca"].as_str().unwrap().to_owned());
            let overdue = Installed {
                identity: cached,
                ip: panel.addr.ip(),
                interface: None,
                renew_at: kio::clock::Wall::UNIX_EPOCH,
            };
            let task = tokio::task::spawn_local(async move {
                let _ = renew(&api_client, &state, rx, None, overdue).await;
            });
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            task.abort();
            let _ = task.await;

            let api_client = Api::new(&panel.url, TOKEN.into()).unwrap();
            let state = State::open(panel.path(""), panel.bind, panel.detector.clone()).unwrap();
            let cached = state.cached().unwrap();
            let (_tx, rx) = watch::channel(panel.snapshot["mesh_ca"].as_str().unwrap().to_owned());
            let soon = Installed {
                identity: cached,
                ip: panel.addr.ip(),
                interface: None,
                renew_at: kio::clock::Wall::now().saturating_add(Duration::from_millis(50)),
            };
            let task = tokio::task::spawn_local(async move {
                let _ = renew(&api_client, &state, rx, None, soon).await;
            });
            let renewed = panel.certificate().await;
            panel.installed(&renewed).await;
            task.abort();
            let _ = task.await;
        })
        .await;
}

#[test]
fn api_percent_decoding_content_type_sse_chunk_bounds_and_upstream_root() {
    moq_tokio::crypto::install_default();
    // Percent-decoding node path segment in Api::new.
    assert_eq!(
        Api::new(
            "https://example.com/v1/projects/p/sites/s/nodes/edge%2D1",
            TOKEN.into()
        )
        .unwrap()
        .id,
        "edge-1"
    );
    assert_eq!(
        Api::new(
            "https://example.com/v1/projects/p/sites/s/nodes/edge%201",
            TOKEN.into()
        )
        .unwrap()
        .id,
        "edge 1"
    );
    assert_eq!(
        Api::new(
            "https://example.com/v1/projects/p/sites/s/nodes/a+b",
            TOKEN.into()
        )
        .unwrap()
        .id,
        "a+b"
    );
    for bad in [
        "https://example.com/v1/projects/p/sites/s/nodes/edge%2",
        "https://example.com/v1/projects/p/sites/s/nodes/edge%ZZ",
        "https://example.com/v1/projects/p/sites/s/nodes/%FF",
    ] {
        assert!(Api::new(bad, TOKEN.into()).is_err(), "{bad}");
    }

    // RFC 9110 Content-Type parsing.
    for valid in [
        "text/event-stream",
        "Text/Event-Stream; charset=utf-8",
        " text/event-stream ; charset=UTF-8",
        "TEXT/EVENT-STREAM",
    ] {
        assert!(api::is_event_stream_content_type(valid), "{valid:?}");
    }
    for invalid in [
        "text/plain",
        "text/event-stream2",
        "",
        "; text/event-stream",
    ] {
        assert!(!api::is_event_stream_content_type(invalid), "{invalid:?}");
    }

    // Upstream token_root overlap validation against uplink URL path.
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let mesh = Mesh::direct();
    let bad_tok = token(&signing, "a"); // root = "project"
    let bad_snapshot: Snapshot = serde_json::from_value(json!({
        "id": "edge",
        "mesh_ca": mesh.root,
        "auth_keys": [],
        "kixel": false,
        "peers": [],
        "upstreams": [{
            "url": "https://cdn.example/other",
            "root": "other",
            "token": bad_tok
        }],
        "revoked_certs": []
    }))
    .unwrap();
    assert!(
        bad_snapshot.plan("edge").is_err(),
        "disjoint upstream token root must be rejected"
    );
    let good_snapshot: Snapshot = serde_json::from_value(json!({
        "id": "edge",
        "mesh_ca": mesh.root,
        "auth_keys": [],
        "kixel": false,
        "peers": [],
        "upstreams": [{
            "url": "https://cdn.example/project/sub",
            "root": "project/sub",
            "token": bad_tok
        }],
        "revoked_certs": []
    }))
    .unwrap();
    assert!(good_snapshot.plan("edge").is_ok());

    // Incremental SSE chunk consumption bounds.
    let base = json!({
        "id": "edge",
        "mesh_ca": mesh.root,
        "auth_keys": [],
        "kixel": false,
        "peers": [],
        "upstreams": [],
        "revoked_certs": []
    });
    let mut padded = base.clone();
    // Make each event > MAX_DOCUMENT / 2 so two events in one chunk exceed MAX_DOCUMENT!
    let pad = "a".repeat(api::MAX_DOCUMENT / 2 + 1024);
    padded["extra"] = json!(pad);
    let ev = format!("event: snapshot\ndata: {padded}\n\n");
    assert!(ev.len() < api::MAX_DOCUMENT);
    let combined = format!("{ev}{ev}");
    assert!(combined.len() > api::MAX_DOCUMENT);
    let mut parser = api::SseParser::default();
    let mut offset = 0;
    let first = parser
        .next_in_chunk(combined.as_bytes(), &mut offset)
        .unwrap()
        .expect("first event");
    assert_eq!(first.id, "edge");
    let second = parser
        .next_in_chunk(combined.as_bytes(), &mut offset)
        .unwrap()
        .expect("second event in same chunk");
    assert_eq!(second.id, "edge");
    assert_eq!(offset, combined.len());

    // Unfinished line > MAX_DOCUMENT is rejected immediately.
    let mut parser = api::SseParser::default();
    let mut offset = 0;
    let huge_line = vec![b'x'; api::MAX_DOCUMENT + 1];
    assert!(parser.next_in_chunk(&huge_line, &mut offset).is_err());

    // Exact MAX_DOCUMENT line split with '\r' at end of chunk 1 and '\n' at start of chunk 2 succeeds.
    let mut parser = api::SseParser::default();
    let mut exact = vec![b':'; api::MAX_DOCUMENT];
    exact.push(b'\r');
    let mut offset = 0;
    assert!(parser.next_in_chunk(&exact, &mut offset).unwrap().is_none());
    let mut offset = 0;
    assert!(parser.next_in_chunk(b"\n", &mut offset).unwrap().is_none());

    // Accumulated multi-line `data:` exceeding MAX_DOCUMENT is rejected.
    let mut parser = api::SseParser::default();
    let half = "x".repeat(api::MAX_DOCUMENT / 2 + 10);
    let multi = format!("event: snapshot\ndata: {half}\ndata: {half}\n\n");
    let mut offset = 0;
    assert!(parser.next_in_chunk(multi.as_bytes(), &mut offset).is_err());
}

#[tokio::test]
async fn control_upstream_priority_implementation_token_and_two_phase_drain() {
    tokio::task::LocalSet::new()
        .run_until(control_lifecycle())
        .await;
}

async fn control_lifecycle() {
    let mesh = Mesh::new();
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();

    // 1. Snapshot::plan demotes every control upstream with priority -1 while
    // leaving local peers at default priority (None / 0).
    let plan_snapshot: Snapshot = serde_json::from_value(json!({
        "id": "edge",
        "mesh_ca": mesh.root,
        "auth_keys": [signing.verifying().unwrap().to_jwk()],
        "kixel": false,
        "upstreams": [{
            "url": "https://upstream.example/project",
            "root": "project",
            "token": token(&signing, "up")
        }],
        "peers": [{
            "id": "lan-peer",
            "url": "https://10.0.0.2:4443/",
            "root": "project",
            "cert_hashes": [{
                "hash": "ab".repeat(32),
                "expires": (OffsetDateTime::now_utc() + Duration::from_secs(3600)).unix_timestamp()
            }]
        }],
        "revoked_certs": []
    }))
    .unwrap();
    let plan = plan_snapshot.plan("edge").unwrap();
    assert_eq!(plan.dials().len(), 2);
    let (up_peer, up_id) = &plan.dials()[0];
    assert!(up_id.is_none());
    assert!(up_peer.upstream());
    assert_eq!(up_peer.priority(), Some(-1));
    assert_eq!(up_peer.cost(), Some(crate::UPSTREAM_COST));
    let (local_peer, local_id) = &plan.dials()[1];
    assert_eq!(local_id.as_deref(), Some("lan-peer"));
    assert!(!local_peer.upstream());
    assert_eq!(local_peer.priority(), None);
    assert_eq!(local_peer.cost(), Some(crate::LOCAL_COST));

    // 2. Real control-mode nodes: verify wire implementation token (`kixel/<version>`)
    // in both directions, plus two-phase shutdown (immediate external refusal while
    // live peer continues serving draining external client, then clean cluster drain).
    let mut peer_panel = Panel::new(mesh.clone(), "peer").await;
    peer_panel.snapshot["kixel"] = json!(false);
    let mut edge_panel = public(&mesh, "edge", &signing).await;
    edge_panel.slow_drain();
    edge_panel.snapshot["kixel"] = json!(false);

    // Raw moq-relay upstream bound on the same LAN IP as `edge` (avoiding
    // loopback/LAN mixing) so we inspect `admission.request.implementation`.
    let raw_key = KeyPair::generate().unwrap();
    let mut raw_params = CertificateParams::new(Vec::new()).unwrap();
    raw_params.subject_alt_names = vec![SanType::IpAddress(edge_panel.addr.ip())];
    let raw_csr = raw_params
        .serialize_request(&raw_key)
        .unwrap()
        .pem()
        .unwrap();
    let raw_cert = mesh.sign(
        CertificateSigningRequestParams::from_pem(&raw_csr).unwrap(),
        OffsetDateTime::now_utc() + LIFETIME,
    );
    let raw_cert_path = edge_panel.dir.path().join("raw-upstream.pem");
    let raw_key_path = edge_panel.dir.path().join("raw-upstream.key");
    fs::write(&raw_cert_path, raw_cert["certPem"].as_str().unwrap()).unwrap();
    fs::write(&raw_key_path, raw_key.serialize_pem()).unwrap();
    let mut raw_cfg = moq_relay::Config::default();
    raw_cfg.listen.config.bind = Some(moq_tokio::listen::Bind::Addr(SocketAddr::new(
        edge_panel.addr.ip(),
        0,
    )));
    raw_cfg.listen.config.tls.cert = vec![raw_cert_path];
    raw_cfg.listen.config.tls.key = vec![raw_key_path];
    let mut raw_upstream = moq_relay::Relay::load(raw_cfg)
        .await
        .unwrap()
        .with_signals(false);
    let raw_addr = raw_upstream.quic_addr().unwrap();
    let mut raw_admissions = raw_upstream.admissions().unwrap();
    let raw_trigger = raw_upstream.shutdown_trigger().clone();
    let raw_task = tokio::spawn(raw_upstream.run());

    let mut peer_node = peer_panel.start(&[]).await;
    let peer_cert = peer_panel.certificate().await;
    let mut edge_node = edge_panel.start(&[]).await;
    let edge_cert = edge_panel.certificate().await;

    // Peer accepts inbound from edge; edge dials peer AND raw_upstream.
    let mut edge_inbound = edge_panel.peer(&edge_cert);
    let unused = UdpSocket::bind((edge_panel.addr.ip(), 0)).unwrap();
    edge_inbound["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
    peer_panel.snapshot["peers"] = json!([edge_inbound]);
    peer_panel.apply(&mut peer_node).await;

    let mut peer_outbound = peer_panel.peer(&peer_cert);
    peer_outbound["root"] = json!("project");
    edge_panel.snapshot["peers"] = json!([peer_outbound]);
    edge_panel.snapshot["upstreams"] = json!([{
        "url": format!("https://{raw_addr}/project"),
        "root": "project",
        "token": token(&signing, "edge-up"),
        "dial": [],
        "accept": []
    }]);
    edge_panel.apply(&mut edge_node).await;

    // Dialed upstream observes `kixel/<version>` in SETUP.
    let admission = timeout(WAIT, raw_admissions.next())
        .await
        .expect("raw upstream admission timeout")
        .expect("raw upstream admission");
    assert_eq!(
        admission.request.implementation.as_deref(),
        Some(crate::IMPLEMENTATION),
        "control-mode outbound dial must advertise kixel/<version>"
    );
    drop(admission);

    // Withdraw raw_upstream (which refused admission) so only the healthy peer link remains.
    edge_panel.snapshot["upstreams"] = json!([]);
    edge_panel.apply(&mut edge_node).await;
    edge_node.links(1).await;

    // Publish a live broadcast on `peer_node`, subscribe from a real external JWT viewer on `edge_node`.
    let route = peer_node
        .live
        .cluster
        .origin
        .route("cam", Default::default())
        .unwrap();
    let track = route
        .broadcast()
        .create_track(
            "video",
            moq_net::track::Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .unwrap();
    let mut edge_routes = edge_node.live.cluster.origin.consume().routes();
    timeout(WAIT, async {
        while let Some(event) = edge_routes.next().await {
            if event.announce.prefix.as_str() == "project/cam"
                && matches!(
                    event.kind,
                    moq_net::origin::RouteKind::Start
                        | moq_net::origin::RouteKind::Update
                        | moq_net::origin::RouteKind::Restart
                )
            {
                return;
            }
        }
        panic!("origin closed");
    })
    .await
    .expect("peer route on edge");

    let mut viewer_cfg = moq_tokio::connect::Config::default();
    viewer_cfg.version = vec!["moq-lite-07".parse().unwrap()];
    viewer_cfg.tls.root = vec![edge_panel.path("ca.pem")];
    viewer_cfg.tls.system_roots = Some(false);
    let viewer_url: url::Url = public_url(edge_node.live.public, "project")
        .parse()
        .unwrap();
    let viewer_origin = moq_tokio::origin::spawn();
    let viewer_conn = timeout(
        WAIT,
        viewer_cfg
            .clone()
            .init(Default::default())
            .unwrap()
            .with_reconnect(true)
            .with_credentials(vec![token(&signing, "viewer").parse().unwrap()])
            .with_subscriber(viewer_origin.clone())
            .connect(viewer_url.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    let broadcast = timeout(WAIT, viewer_origin.consume().request("cam", None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        viewer_conn.monitor().peer_implementation().as_deref(),
        Some(crate::IMPLEMENTATION),
        "control-mode public listener must advertise kixel/<version>"
    );
    let mut sub = timeout(WAIT, broadcast.track("video").unwrap().subscribe(None))
        .await
        .unwrap()
        .unwrap();

    let send_frame = |ms: u64, data: &[u8]| {
        let g = track
            .append_group(moq_net::frame::Frame::new(
                moq_net::Timestamp::from_millis(ms).unwrap(),
                data,
            ))
            .unwrap();
        let end = g.start + 1;
        g.finish_at(end).unwrap();
    };
    send_frame(10, b"before-shutdown");
    let mut g = timeout(WAIT, sub.recv_group())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        &timeout(WAIT, g.read_frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .payload[..],
        b"before-shutdown"
    );

    // Start Phase 1 (external drain): new external clients refused immediately,
    // while peer continues serving the draining external viewer.
    edge_node.live.trigger.start();
    let mut ext_shutdown = edge_node.live.shutdown.clone();
    timeout(WAIT, ext_shutdown.started()).await.unwrap();
    assert!(
        timeout(
            WAIT,
            viewer_cfg
                .clone()
                .init(Default::default())
                .unwrap()
                .with_reconnect(false)
                .with_credentials(vec![token(&signing, "newcomer").parse().unwrap()])
                .connect(viewer_url)
        )
        .await
        .unwrap()
        .is_err(),
        "control-mode draining node must refuse new external clients immediately"
    );

    send_frame(20, b"during-control-drain");
    let mut g = timeout(WAIT, sub.recv_group())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        &timeout(WAIT, g.read_frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .payload[..],
        b"during-control-drain"
    );

    // Closing the draining external client advances Phase 2 and exits cleanly.
    viewer_conn.close().await.unwrap();
    drop(sub);
    timeout(WAIT, edge_node.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    peer_node.stop().await;
    raw_trigger.start();
    raw_task.await.unwrap().unwrap();
}
