//! End-to-end invariants for the node policy and relay topology.
//!
//! The first three tests use moq-relay's in-memory network. This keeps the tests
//! deterministic while still running the real origin, cache, route, and peer
//! drivers. The admission tests exercise the same requests the QUIC listeners
//! hand to the embedded decider.

use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result};
use base64::Engine;
use futures_util::StreamExt;
use kixel_net::{
    Path as KixelPath,
    link::{Attach, CloseCode, Credential, Service},
    stream::{self, Role},
    transport::poll::{RecvStream as _, SendStream as _},
};
use moq_auth::{Algorithm, Claims, Prefix, SigningKey, Token, Transport};
use moq_net::link::push;
use moq_net::track::Order;
use moq_net::{frame::Frame, origin::RouteKind, track::Info};
use moq_relay::{cluster, sim};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::test::{prefixes, tls_request};
use crate::{Endpoint, KixelSetting, LOCAL_COST, PeerAdmission, Policy, PrefixInput};

fn sim_run<F>(test: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    moq_tokio::crypto::install_default();
    kio::clock::sim::run(test);
}

struct IdentityFiles {
    cert: PathBuf,
    key: PathBuf,
    public_cert: PathBuf,
    public_key: PathBuf,
    hash: String,
}

struct MeshFiles {
    root: PathBuf,
    nodes: HashMap<String, IdentityFiles>,
    intermediate_hash: String,
}

fn mesh_files(dir: &Path) -> MeshFiles {
    let mut root_params = CertificateParams::new(Vec::new()).expect("root params");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "kixel test mesh");
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
    let root_cert = root_params.self_signed(&root_key).expect("root cert");
    let issuer = Issuer::new(root_params, root_key);
    let root = dir.join("mesh-root.pem");
    std::fs::write(&root, root_cert.pem()).expect("write root");

    let mut nodes = HashMap::new();
    for name in ["local", "upstream", "edge", "unlisted", "revoked"] {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
        let mut params = CertificateParams::new(["localhost".to_owned()]).expect("leaf params");
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.signed_by(&key, &issuer).expect("leaf cert");
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        let cert_pem = cert.pem();
        std::fs::write(&cert_path, &cert_pem).expect("write leaf");
        std::fs::write(
            &key_path,
            pem::encode(&pem::Pem::new("PRIVATE KEY", key.serialized_der())),
        )
        .expect("write leaf key");
        let public_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("public key");
        let mut public_params =
            CertificateParams::new(["localhost".to_owned()]).expect("public params");
        public_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("{name} public"));
        public_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let public_cert = public_params
            .signed_by(&public_key, &issuer)
            .expect("public cert");
        let public_cert_path = dir.join(format!("{name}-public.pem"));
        let public_key_path = dir.join(format!("{name}-public.key"));
        std::fs::write(&public_cert_path, public_cert.pem()).expect("write public cert");
        std::fs::write(
            &public_key_path,
            pem::encode(&pem::Pem::new("PRIVATE KEY", public_key.serialized_der())),
        )
        .expect("write public key");
        let hash = moq_tokio::tls::Certificates::from_pem(cert_pem.as_bytes())
            .expect("parse leaf")
            .fingerprints()
            .into_iter()
            .next()
            .expect("leaf fingerprint");
        nodes.insert(
            name.to_owned(),
            IdentityFiles {
                cert: cert_path,
                key: key_path,
                public_cert: public_cert_path,
                public_key: public_key_path,
                hash,
            },
        );
    }

    // Keep one client chain with a revoked intermediate so the socket test
    // exercises both leaf and chain revocation after the TLS handshake.
    let intermediate_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("intermediate key");
    let mut intermediate_params = CertificateParams::new(Vec::new()).expect("intermediate params");
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    intermediate_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "kixel test intermediate");
    let intermediate_cert = intermediate_params
        .clone()
        .signed_by(&intermediate_key, &issuer)
        .expect("intermediate cert");
    let intermediate_issuer = Issuer::new(intermediate_params, intermediate_key);
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("chain leaf key");
    let mut leaf_params =
        CertificateParams::new(["localhost".to_owned()]).expect("chain leaf params");
    leaf_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "revoked-intermediate");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &intermediate_issuer)
        .expect("chain leaf cert");
    let cert_pem = format!("{}{}", leaf_cert.pem(), intermediate_cert.pem());
    let cert_path = dir.join("revoked-intermediate.pem");
    let key_path = dir.join("revoked-intermediate.key");
    std::fs::write(&cert_path, &cert_pem).expect("write chain leaf");
    std::fs::write(
        &key_path,
        pem::encode(&pem::Pem::new("PRIVATE KEY", leaf_key.serialized_der())),
    )
    .expect("write chain leaf key");
    let hash = moq_tokio::tls::Certificates::from_pem(cert_pem.as_bytes())
        .expect("parse chain leaf")
        .fingerprints()
        .into_iter()
        .next()
        .expect("chain leaf fingerprint");
    nodes.insert(
        "revoked-intermediate".into(),
        IdentityFiles {
            cert: cert_path.clone(),
            key: key_path.clone(),
            public_cert: cert_path,
            public_key: key_path,
            hash,
        },
    );
    // The intermediate fingerprint is the second certificate in the chain.
    let intermediate_hash =
        moq_tokio::tls::Certificates::from_pem(intermediate_cert.pem().as_bytes())
            .expect("parse intermediate")
            .fingerprints()
            .into_iter()
            .next()
            .expect("intermediate fingerprint");
    MeshFiles {
        root,
        nodes,
        intermediate_hash,
    }
}

fn node_cli(identity: &IdentityFiles, mesh: &MeshFiles, auth_key: &Path) -> crate::Cli {
    crate::Cli {
        listen: Some("127.0.0.1:0".into()),
        listen_cert: Some(identity.public_cert.clone()),
        listen_key: Some(identity.public_key.clone()),
        cluster_listen: Some("127.0.0.1:0".into()),
        auth_key: Some(auth_key.to_owned()),
        mesh_ca: vec![mesh.root.clone()],
        peer_cert: Some(identity.cert.clone()),
        peer_key: Some(identity.key.clone()),
        ..Default::default()
    }
}

fn inbound_endpoint(id: &str, hash: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: None,
        id: Some(id.into()),
        root: Some("tenant-a".into()),
        cert_hashes: vec![crate::CertificateHash::Text(hash.into())],
        ..Default::default()
    }
}

fn inbound_tunnel_endpoint(id: &str, hash: &str, path: &str) -> crate::Endpoint {
    crate::Endpoint {
        url: None,
        id: Some(id.into()),
        root: None,
        cert_hashes: vec![crate::CertificateHash::Text(hash.into())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    }
}

struct RunningNode {
    bound: Vec<std::net::SocketAddr>,
    origin: moq_net::origin::Producer,
    public: std::net::SocketAddr,
    cluster: std::net::SocketAddr,
    trigger: moq_relay::shutdown::Trigger,
    relay: tokio::task::JoinHandle<anyhow::Result<()>>,
    peers: moq_relay::cluster::Peers,
    tunnels: Option<moq_relay::kixel::Tunnels>,
    flows: Option<moq_relay::kixel::Flows>,
}

async fn start_node(config: crate::NodeConfig) -> RunningNode {
    let relay = moq_relay::Relay::load(config.relay)
        .await
        .expect("load kixel relay");
    let ready = relay.ready();
    let origin = relay.cluster().origin.clone();
    let public = relay.quic_addr().expect("public listener");
    let cluster = relay.cluster_addr().expect("cluster listener");
    let trigger = relay.shutdown_trigger().clone();
    let peers = relay.cluster().peers();
    let tunnels = relay
        .cluster()
        .kixel()
        .map(moq_relay::kixel::Kixel::tunnels);
    let flows = relay.cluster().kixel().map(moq_relay::kixel::Kixel::flows);
    let proxies = crate::spawn_proxies(&config.proxy, &relay)
        .await
        .expect("start proxies");
    let bound = proxies.bound.clone();
    let relay_task = tokio::spawn(crate::run_node(relay, config.policy, proxies));
    ready.wait().await.expect("relay ready");
    RunningNode {
        origin,
        public,
        cluster,
        trigger,
        relay: relay_task,
        bound,
        peers,
        tunnels,
        flows,
    }
}

async fn wait_for_tunnel(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("readiness path");
    let tunnels = node.tunnels.clone().expect("kixel enabled");
    kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            match tunnels
                .dial(kixel_net::stream::Dial::new(path.clone()), None)
                .await
            {
                Ok(dialed) => {
                    let mut answer = dialed.answer;
                    answer.accepted().await.expect("readiness tunnel accepted");
                    return;
                }
                Err(kixel_net::stream::Error::Refused(_)) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("readiness tunnel failed: {error}"),
            }
        }
    })
    .await
    .expect("tunnel route timeout");
}

async fn wait_for_flow(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("readiness path");
    let flows = node.flows.clone().expect("kixel enabled");
    kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            let dial = kixel_net::stream::Dial::new(path.clone()).with_protocol("udp");
            match flows.dial(dial, None).await {
                Ok(mut dialing) => match kio::wait(|waiter| dialing.poll_accepted(waiter)).await {
                    Ok(flow) => {
                        drop(flow);
                        return;
                    }
                    Err(kixel_net::stream::Error::Refused(_)) => {}
                    Err(error) => panic!("readiness flow failed: {error}"),
                },
                Err(kixel_net::stream::Error::Refused(_)) => {}
                Err(error) => panic!("readiness flow dial failed: {error}"),
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("flow route timeout");
}

async fn wait_for_refused_tunnel(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("refusal path");
    let tunnels = node.tunnels.clone().expect("kixel enabled");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut saw_refusal = false;
    while tokio::time::Instant::now() < deadline {
        match tunnels
            .dial(kixel_net::stream::Dial::new(path.clone()), None)
            .await
        {
            Ok(_) => panic!("scope refusal unexpectedly opened a tunnel"),
            Err(kixel_net::stream::Error::Refused(code)) => {
                assert!(
                    matches!(
                        code,
                        kixel_net::stream::RefuseCode::UNROUTABLE
                            | kixel_net::stream::RefuseCode::UNAUTHORIZED
                    ),
                    "unexpected refusal code {code:?}"
                );
                saw_refusal = true;
            }
            Err(error) => panic!("scope refusal failed unexpectedly: {error}"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(saw_refusal, "scope refusal did not return a refusal");
}

async fn wait_for_refused_flow(node: &RunningNode, path: &str) {
    let path = KixelPath::new(path).expect("refusal path");
    let flows = node.flows.clone().expect("kixel enabled");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut saw_refusal = false;
    while tokio::time::Instant::now() < deadline {
        let dial = kixel_net::stream::Dial::new(path.clone()).with_protocol("udp");
        match flows.dial(dial, None).await {
            Ok(mut dialing) => match kio::wait(|waiter| dialing.poll_accepted(waiter)).await {
                Ok(_) => panic!("scope refusal unexpectedly opened a UDP flow"),
                Err(kixel_net::stream::Error::Refused(code)) => {
                    assert!(
                        matches!(
                            code,
                            kixel_net::stream::RefuseCode::UNROUTABLE
                                | kixel_net::stream::RefuseCode::UNAUTHORIZED
                        ),
                        "unexpected UDP refusal code {code:?}"
                    );
                    saw_refusal = true;
                }
                Err(error) => panic!("UDP scope refusal failed unexpectedly: {error}"),
            },
            Err(kixel_net::stream::Error::Refused(code)) => {
                assert!(
                    matches!(
                        code,
                        kixel_net::stream::RefuseCode::UNROUTABLE
                            | kixel_net::stream::RefuseCode::UNAUTHORIZED
                    ),
                    "unexpected UDP refusal code {code:?}"
                );
                saw_refusal = true;
            }
            Err(error) => panic!("UDP scope refusal failed unexpectedly: {error}"),
        }
        tokio::task::yield_now().await;
    }
    assert!(saw_refusal, "UDP scope refusal did not return a refusal");
}

async fn expect_reset(bind: std::net::SocketAddr) {
    // The RST can arrive before the client observes connect completion.
    let result = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::net::TcpStream::connect(bind)
            .await?
            .read(&mut [0])
            .await
    })
    .await
    .expect("reset timeout");
    assert_eq!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
}

async fn stop_node(node: RunningNode) {
    node.trigger.start();
    node.relay
        .await
        .expect("relay task")
        .expect("relay shutdown");
}

async fn wait_for_peer(node: &RunningNode) {
    let mut peers = node.peers.clone();
    kio::clock::timeout(Duration::from_secs(10), async move {
        loop {
            let snapshot = kio::wait(|waiter| peers.poll_changed(waiter))
                .await
                .expect("peer snapshot");
            let connected = snapshot
                .peers
                .iter()
                .any(|peer| !peer.connections.is_empty());
            if connected {
                return;
            }
        }
    })
    .await
    .expect("peer connection timeout");
}

fn tenant_jwt(signing: &SigningKey) -> String {
    signing
        .sign(
            &Claims::default()
                .with_root("tenant-a")
                .with_publish(["cam".parse::<Prefix>().expect("cam prefix")])
                .with_subscribe(["cam".parse::<Prefix>().expect("cam prefix")]),
        )
        .expect("sign tenant JWT")
        .to_string()
}

async fn connect_cluster(
    root: &Path,
    identity: &IdentityFiles,
    addr: std::net::SocketAddr,
) -> Result<moq_tokio::Connection> {
    cluster_request(root, identity, addr, None).await
}

async fn cluster_request(
    root: &Path,
    identity: &IdentityFiles,
    addr: std::net::SocketAddr,
    jwt: Option<&str>,
) -> Result<moq_tokio::Connection> {
    let mut config = moq_tokio::connect::Config::default();
    config.version = vec!["moq-lite-07".parse().expect("lite-07")];
    config.tls.root = vec![root.to_owned()];
    config.tls.system_roots = Some(false);
    config.tls.cert = Some(identity.cert.clone());
    config.tls.key = Some(identity.key.clone());
    let client = config
        .init(Default::default())
        .context("init cluster mTLS client")?
        .with_reconnect(false);
    let mut url: url::Url = format!("moql://localhost:{}/tenant-a", addr.port())
        .parse()
        .expect("cluster URL");
    if let Some(jwt) = jwt {
        url.query_pairs_mut().append_pair("jwt", jwt);
    }
    let connection = kio::clock::timeout(Duration::from_secs(10), client.connect(url))
        .await
        .context("cluster connect timeout")?
        .context("cluster connect")?;
    Ok(connection)
}

async fn connect_viewer(
    root: &Path,
    jwt: &str,
    public: std::net::SocketAddr,
) -> Result<(
    moq_tokio::Connection,
    moq_net::origin::Producer,
    moq_net::track::Subscriber,
)> {
    let origin = moq_tokio::origin::spawn();
    let client = tenant_client(root, jwt).with_subscriber(origin.clone());
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .expect("viewer URL");
    let session = kio::clock::timeout(Duration::from_secs(10), client.connect(url))
        .await
        .context("viewer connect timeout")?
        .context("viewer connect")?;
    let broadcast = origin
        .consume()
        .request("cam", None)
        .await
        .context("viewer request")?;
    let subscriber = broadcast
        .track("video")
        .context("viewer video track")?
        .subscribe(None)
        .await
        .context("viewer subscribe")?;
    Ok((session, origin, subscriber))
}

fn tenant_client(root: &Path, jwt: &str) -> moq_tokio::Client {
    let mut config = moq_tokio::connect::Config::default();
    config.version = vec!["moq-lite-07".parse().expect("lite-07")];
    config.tls.root = vec![root.to_owned()];
    config.tls.system_roots = Some(false);
    config
        .init(Default::default())
        .expect("init tenant client")
        .with_credentials(vec![jwt.parse().expect("JWT token")])
        .with_reconnect(false)
}

async fn publish_live(
    client: moq_tokio::Client,
    public: std::net::SocketAddr,
    payload: &'static [u8],
) -> (
    moq_tokio::Connection,
    moq_net::origin::Route,
    moq_net::track::Producer,
) {
    let origin = moq_tokio::origin::spawn();
    let route = origin
        .route("cam", Default::default())
        .expect("publish route");
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("publish track");
    let url: url::Url = format!("https://localhost:{}/tenant-a", public.port())
        .parse()
        .expect("publisher URL");
    let session = kio::clock::timeout(
        Duration::from_secs(10),
        client.with_publisher(origin.consume()).connect(url),
    )
    .await
    .expect("publisher connect timeout")
    .expect("publisher connect");
    let group = track
        .append_group(Frame::new(
            moq_net::Timestamp::from_millis(1).expect("timestamp"),
            payload,
        ))
        .expect("publisher group");
    #[allow(deprecated)]
    group.finish().expect("finish publisher group");
    (session, route, track)
}

async fn edge_cluster(net: &sim::Net, name: &str, peers: Vec<cluster::Peer>) -> cluster::Cluster {
    let mut config = cluster::Config::default();
    config.connect = peers;
    let mut options = cluster::Options::new(config);
    options.cache = Some(moq_relay::cache::Cache::unbounded());
    options.sim = Some(moq_tokio::client::Sim::Network(net.network(name)));
    let mut connect = moq_tokio::connect::Config::default();
    connect.version = vec!["moq-lite-07".parse().expect("lite-07")];
    let (cluster, driver) = cluster::Cluster::new(options).expect("cluster init");
    let mut client = moq_tokio::client::Config::default();
    client.connect = connect;
    client.sim = Some(moq_tokio::client::Sim::Network(net.network(name)));
    let cluster = cluster.with_connect(client);
    drop(kio::clock::sim::spawn(async move {
        driver.run().await.expect("cluster driver")
    }));
    let started = cluster.clone().start().await.expect("cluster start");
    drop(kio::clock::sim::spawn(async move {
        started.run().await.expect("cluster run")
    }));
    cluster
}

fn publish_track(
    origin: &moq_net::origin::Producer,
    path: &str,
) -> (moq_net::origin::Route, moq_net::track::Producer) {
    let route = origin
        .route(path, Default::default())
        .expect("publish route");
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("track");
    (route, track)
}

struct AnycastNode {
    _dir: tempfile::TempDir,
    root: PathBuf,
    signing: SigningKey,
    origin: moq_net::origin::Producer,
    public: std::net::SocketAddr,
    trigger: moq_relay::shutdown::Trigger,
    relay: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn start_anycast_node() -> AnycastNode {
    start_anycast_node_with_limits(64, moq_relay::Size::from(4 << 10)).await
}

async fn start_anycast_node_with_limits(
    push_groups: usize,
    push_buffer: moq_relay::Size,
) -> AnycastNode {
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");
    let identity = mesh.nodes.get("local").expect("local identity");
    let mut cli = node_cli(identity, &mesh, &auth_key);
    cli.kixel = Some(true);
    let mut config = cli.resolve().expect("resolve anycast node");
    config.relay.kixel.client.pushes = 128;
    config.relay.kixel.client.push_groups = push_groups;
    config.relay.kixel.client.push_buffer = push_buffer;
    let node = start_node(config).await;
    AnycastNode {
        _dir: dir,
        root: mesh.root,
        signing,
        origin: node.origin,
        public: node.public,
        trigger: node.trigger,
        relay: node.relay,
    }
}

async fn stop_anycast_node(node: AnycastNode) {
    node.trigger.start();
    node.relay
        .await
        .expect("relay task")
        .expect("relay shutdown");
}

fn anycast_jwt(signing: &SigningKey, push: bool, listen: bool) -> String {
    let mut claims = Claims::default().with_root("tenant-a");
    if push {
        claims = claims.with_push([Prefix::all()]);
    }
    if listen {
        claims = claims.with_listen([Prefix::all()]);
    }
    signing.sign(&claims).expect("sign anycast JWT").to_string()
}

async fn anycast_link(
    node: &AnycastNode,
    jwt: &str,
) -> Result<(moq_tokio::link::Link, push::Port, push::Switch)> {
    let client = tenant_client(&node.root, jwt);
    let url: url::Url = format!("https://localhost:{}/tenant-a", node.public.port())
        .parse()
        .expect("anycast URL");
    let dialed = kio::clock::timeout(
        Duration::from_secs(10),
        client.link(url, moq_tokio::link::Config::default()),
    )
    .await
    .context("anycast link timeout")??;
    let (switch, timers) = push::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let config = kixel_net::link::Config::new()
        .with_credential(Credential::new(jwt.to_owned())?)
        .with_grant(kixel_net::auth::Grant::all())
        .with_service(Service::MoqPush, Attach::new(switch.node().clone()));
    let link = dialed.start(config)?;
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| link.poll_decided(waiter)),
    )
    .await
    .context("anycast auth timeout")??;
    let (port, driver) = switch.attach(&link, Role::Client, push::Limits::default())?;
    tokio::spawn(driver.run());
    Ok((link, port, switch))
}

fn anycast_source(payload: &'static [u8]) -> (moq_net::track::Producer, moq_net::track::Finished) {
    let source = moq_net::broadcast::Info::new()
        .produce()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("anycast source");
    #[allow(deprecated)]
    source
        .append_group(Frame::new(moq_net::Timestamp::ZERO, payload))
        .expect("anycast group")
        .finish()
        .expect("finish anycast group");
    #[allow(deprecated)]
    let finished = source.clone().finish().expect("finish anycast source");
    (source, finished)
}

async fn hold_track(origin: &moq_net::origin::Producer, path: &str) -> moq_net::track::Subscriber {
    let broadcast = origin
        .consume()
        .follow(path, None)
        .expect("follow")
        .available()
        .await
        .expect("route lookup")
        .expect("broadcast available");
    broadcast
        .track("video")
        .expect("video track")
        .subscribe(None)
        .await
        .expect("subscribe")
}

#[test]
fn single_upstream_copy_is_shared_and_closes_when_idle() {
    sim_run(async {
        let net = sim::Net::new();
        let upstream_origin = sim::relay_origin();
        let mut accepted = net.upstream("upstream", &upstream_origin);
        let edge = edge_cluster(
            &net,
            "edge",
            vec![cluster::Peer::new(net.url("upstream")).with_upstream(true)],
        )
        .await;
        let (_published, upstream_track) = publish_track(&upstream_origin, "tenant-a/cam");

        let mut subscribers = Vec::new();
        for _ in 0..3 {
            subscribers.push(hold_track(&edge.origin, "tenant-a/cam").await);
        }
        let group = upstream_track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"frame",
            ))
            .expect("group");
        #[allow(deprecated)]
        group.finish().expect("finish group");
        for subscriber in &mut subscribers {
            let mut group = subscriber
                .recv_group()
                .await
                .expect("receive group")
                .expect("published group");
            let frame = group
                .read_frame()
                .await
                .expect("read frame")
                .expect("published frame");
            assert_eq!(&frame.payload[..], b"frame");
        }
        let mut upstream_demand = upstream_track.clone();
        let demand = kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
            .await
            .expect("upstream demand");
        assert!(
            demand.is_some(),
            "one upstream demand serves all three local viewers"
        );
        let upstream_session = accepted.next().await.expect("upstream connection");
        assert_eq!(
            net.accepted("upstream"),
            1,
            "three local viewers share one link"
        );

        drop(subscribers);
        let idle = kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
            .await
            .expect("idle demand");
        assert!(idle.is_none(), "idle edge closes its upstream subscription");
        drop(upstream_session);
    });
}

#[test]
fn upstream_links_never_transit_between_upstreams() {
    sim_run(async {
        let net = sim::Net::new();
        let a = sim::relay_origin();
        let b = sim::relay_origin();
        let _a_sessions = net.upstream("a", &a);
        let _b_sessions = net.upstream("b", &b);
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut announced = b.consume().routes();
        let seen = events.clone();
        drop(kio::clock::sim::spawn(async move {
            while let Some(event) = announced.next().await {
                if matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                ) {
                    seen.lock().unwrap().push(event.announce.prefix.to_string());
                }
            }
        }));

        let edge = edge_cluster(
            &net,
            "edge",
            vec![
                cluster::Peer::new(net.url("a")).with_upstream(true),
                cluster::Peer::new(net.url("b")).with_upstream(true),
            ],
        )
        .await;
        let (_published, track) = publish_track(&a, "tenant-a/cam");
        let mut viewer = hold_track(&edge.origin, "tenant-a/cam").await;
        let group = track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"frame",
            ))
            .expect("group");
        #[allow(deprecated)]
        group.finish().expect("finish group");
        let mut group = viewer
            .recv_group()
            .await
            .expect("receive group")
            .expect("published group");
        let frame = group
            .read_frame()
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"frame");
        assert!(
            events.lock().unwrap().is_empty(),
            "upstream A's route was not offered to upstream B"
        );
    });
}

#[test]
fn local_mtls_admission_rejects_wrong_ca_unlisted_and_revoked_chain() {
    let leaf = "11".repeat(32);
    let intermediate = "22".repeat(32);
    let root = "33".repeat(32);
    let policy = Policy::new(
        None,
        vec![PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.clone()].into_iter().collect(),
            publish: prefixes(&["tenant-a"]),
            subscribe: prefixes(&["tenant-a"]),
            push: moq_net::Prefixes::new(),
            listen: moq_net::Prefixes::new(),
            dial: moq_net::Prefixes::new(),
            accept: moq_net::Prefixes::new(),
        }],
        [intermediate.clone()].into_iter().collect(),
        false,
    );
    assert!(
        policy
            .admit(&tls_request(&leaf, &[&leaf, &intermediate]))
            .is_err(),
        "revoked intermediate"
    );
    assert!(
        policy
            .admit(&tls_request(&"44".repeat(32), &[&"44".repeat(32)]))
            .is_err(),
        "unlisted leaf"
    );
    assert!(
        policy.admit(&tls_request(&leaf, &[&leaf, &root])).is_ok(),
        "valid chain"
    );

    let mut endpoint = Endpoint::from_url("moqt://127.0.0.1:443".into());
    endpoint
        .cert_hashes
        .push(crate::CertificateHash::Text(leaf));
    endpoint.root = Some("tenant-a".into());
    let node = crate::Cli {
        listen_cert: Some("listen.pem".into()),
        listen_key: Some("listen.key".into()),
        cluster_listen: Some("127.0.0.1:0".into()),
        mesh_ca: vec!["ca.pem".into()],
        peer_cert: Some("cert.pem".into()),
        peer_key: Some("key.pem".into()),
        peers: vec![endpoint],
        ..Default::default()
    };
    assert!(
        node.resolve().is_ok(),
        "mTLS listener and connect policy resolve together"
    );
}

#[test]
fn local_mtls_peer_grant_carries_a_broadcast_over_the_local_link() {
    let leaf = "11".repeat(32);
    let root = "33".repeat(32);
    let policy = Policy::new(
        None,
        vec![PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.clone()].into_iter().collect(),
            publish: prefixes(&["tenant-a"]),
            subscribe: prefixes(&["tenant-a"]),
            push: moq_net::Prefixes::new(),
            listen: moq_net::Prefixes::new(),
            dial: moq_net::Prefixes::new(),
            accept: moq_net::Prefixes::new(),
        }],
        BTreeSet::new(),
        false,
    );
    let lease = policy
        .admit(&tls_request(&leaf, &[&leaf, &root]))
        .expect("peer admission");
    let grant = lease.grant();
    assert_eq!(grant.link, Some(moq_auth::Link::Peer));
    let expires = kio::clock::Wall::from_unix_secs(2_000_000_000);
    let mut rules = policy.rules();
    rules.deadlines.insert(leaf, expires);
    policy.replace(rules);
    assert_eq!(lease.grant().expires, Some(expires));

    sim_run(async {
        let net = sim::Net::new();
        let peer_origin = sim::relay_origin();
        let mut accepted = net.upstream("peer", &peer_origin);
        let edge = edge_cluster(
            &net,
            "edge-mtls",
            vec![cluster::Peer::new(net.url("peer")).with_cost(LOCAL_COST)],
        )
        .await;
        let (_route, track) = publish_track(&peer_origin, "tenant-a/cam");
        let mut viewer = hold_track(&edge.origin, "tenant-a/cam").await;
        let group = track
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(1).unwrap(),
                b"local-peer",
            ))
            .expect("group");
        #[allow(deprecated)]
        group.finish().expect("finish group");
        let mut group = viewer
            .recv_group()
            .await
            .expect("receive group")
            .expect("published group");
        let frame = group
            .read_frame()
            .await
            .expect("read frame")
            .expect("published frame");
        assert_eq!(&frame.payload[..], b"local-peer");
        assert_eq!(net.accepted("peer"), 1);
        drop(accepted.next().await.expect("peer connection"));
    });
}

#[test]
fn client_jwt_isolation_rejects_bad_tokens_and_never_grants_peer_or_tunnel_rights() {
    moq_tokio::crypto::install_default();
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let valid = Claims::default()
        .with_root("tenant-a")
        .with_subscribe(["cam".parse::<Prefix>().unwrap()])
        .with_push(["cam".parse::<Prefix>().unwrap()])
        .with_listen(["cam".parse::<Prefix>().unwrap()])
        .with_id(moq_auth::TokenId::decode("ordinary-jti").unwrap());
    let token = signing.sign(&valid).expect("token");
    let policy = Policy::new(
        Some(signing.verifying().expect("verify key")),
        Vec::new(),
        BTreeSet::new(),
        true,
    );
    let mut request = moq_auth::Request::new("client", Transport::Quic, "/tenant-a/cam");
    request.token = Some(Token::new(Token::OUT_OF_BAND, token));
    let lease = policy.admit(&request).expect("ordinary JWT admitted");
    let grant = lease.grant();
    assert_eq!(grant.link, None);
    assert!(
        grant.root.is_none(),
        "JWT prefixes stay relative to the dialed path"
    );
    assert!(grant.subscribe.path.iter().all(moq_auth::Prefix::is_empty));
    assert_eq!(grant.push, prefixes(&[""]));
    assert_eq!(grant.listen, prefixes(&[""]));
    assert!(grant.dial.is_empty() && grant.accept.is_empty());

    request.token = Some(Token::new(Token::OUT_OF_BAND, b"not-a-jwt"));
    assert!(policy.admit(&request).is_err(), "invalid JWT refused");
    request.token = Some(Token::new(
        Token::OUT_OF_BAND,
        signing
            .sign(
                &Claims::default()
                    .with_root("other")
                    .with_subscribe(["cam".parse::<Prefix>().unwrap()])
                    .with_expires(kio::clock::Wall::UNIX_EPOCH),
            )
            .unwrap(),
    ));
    assert!(
        policy.admit(&request).is_err(),
        "expired or wrong-root JWT refused"
    );
}

#[test]
fn explicit_scopes_keep_kixel_tunnels_empty_by_default() {
    let mut peer = Endpoint::from_url("moqt://peer".into());
    peer.publish = PrefixInput::Many(Vec::new());
    peer.subscribe = PrefixInput::Many(Vec::new());
    peer.dial = PrefixInput::Many(Vec::new());
    peer.accept = PrefixInput::Many(Vec::new());
    assert!(crate::prefixes_or_all(&peer.publish).unwrap().is_empty());
    assert!(crate::prefixes_or_empty(&peer.dial).unwrap().is_empty());
    assert_eq!(KixelSetting::Bool(false).enabled(), Some(false));
}

#[test]
fn upstream_token_root_is_checked_against_the_url_without_being_doubled() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("upstream.jwt");
    let payload = serde_json::to_string(&Claims::default().with_root("tenant-a")).expect("claims");
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    std::fs::write(&token_path, token).expect("token file");
    let base = || crate::Cli {
        listen_cert: Some("listen.pem".into()),
        listen_key: Some("listen.key".into()),
        token_file: Some(token_path.clone()),
        ..Default::default()
    };

    let mut rootless = base();
    rootless
        .upstreams
        .push(crate::Endpoint::from_url("https://relay.example/".into()));
    let rootless = rootless.resolve().expect("rootless upstream");
    assert_eq!(rootless.relay.cluster.connect[0].root(), None);

    let mut nested = base();
    nested.upstreams.push(crate::Endpoint::from_url(
        "https://relay.example/tenant-a/room".into(),
    ));
    let nested = nested.resolve().expect("nested upstream");
    assert_eq!(
        nested.relay.cluster.connect[0].root(),
        Some("tenant-a/room")
    );

    let mut explicit = base();
    explicit.upstreams.push(crate::Endpoint {
        url: Some("https://relay.example/tenant-a/room".into()),
        root: Some("tenant-a".into()),
        ..Default::default()
    });
    let explicit = explicit.resolve().expect("explicit local root upstream");
    assert_eq!(explicit.relay.cluster.connect[0].root(), Some("tenant-a"));

    let mut mismatch = base();
    mismatch.upstreams.push(crate::Endpoint::from_url(
        "https://relay.example/other".into(),
    ));
    assert!(
        mismatch.resolve().is_err(),
        "mismatched roots refuse startup"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_pushes_reach_one_listener_without_broadcast_announcements() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node().await;
    let mut routes = node.origin.consume().routes();
    let (listener_link, listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest").expect("listener path"),
        ))
        .expect("listener claim");

    let mut producers = Vec::new();
    for index in 0..3 {
        let (link, port, _switch) = anycast_link(&node, &anycast_jwt(&node.signing, true, false))
            .await
            .expect("producer link");
        let payload = match index {
            0 => b"producer-0".as_slice(),
            1 => b"producer-1".as_slice(),
            _ => b"producer-2".as_slice(),
        };
        let (source, _finished) = anycast_source(payload);
        let path = format!("ingest/{index}");
        let offer = push::Offer::new(
            moq_net::Path::new(&path).expect("offer path"),
            source.name(),
        );
        let publish = port.publish(offer, &source).expect("publish push");
        let incoming = kio::clock::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("listener timeout");
        assert_eq!(incoming.offer().path.as_str(), path);
        let mut subscriber = incoming.accept(push::Tune::default());
        let mut group = subscriber
            .recv_group()
            .await
            .expect("receive pushed group")
            .expect("pushed group");
        let frame = group
            .read_frame()
            .await
            .expect("read pushed frame")
            .expect("pushed frame");
        assert_eq!(&frame.payload[..], payload);
        assert!(group.read_frame().await.expect("read group end").is_none());
        assert!(
            subscriber
                .recv_group()
                .await
                .expect("read track end")
                .is_none()
        );
        kio::clock::timeout(Duration::from_secs(10), publish.closed())
            .await
            .expect("push completion timeout")
            .expect("push completion");
        producers.push((link, source, _finished));
    }

    let (backup_link, backup_port, backup_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("backup listener link");
    let backup_claim = push::Claim::new(moq_net::Path::new("ingest").expect("backup path"));
    let backup_identity = backup_claim.identity.clone();
    let backup = backup_switch.listen(backup_claim).expect("backup claim");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| backup_port.poll_synced(waiter)),
    )
    .await
    .expect("backup listener sync timeout");
    drop(listener);
    drop(listener_port);
    listener_link.close(CloseCode::NO_ERROR, "failover");
    kio::clock::timeout(Duration::from_secs(10), listener_link.closed())
        .await
        .expect("listener link close timeout");
    drop(listener_link);

    let (producer_link, _producer_port, producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
            .await
            .expect("failover producer link");
    let (source, _finished) = anycast_source(b"failover");
    let failover_path = moq_net::Path::new("ingest/failover").expect("failover path");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| producer_switch.poll_listening(&failover_path, false, waiter)),
    )
    .await
    .expect("backup failover route sync timeout");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| {
            match producer_switch
                .node()
                .poll_route(None, &failover_path, None, None, waiter)
            {
                std::task::Poll::Ready(toward)
                    if toward.len() == 1 && toward[0].identity == backup_identity =>
                {
                    std::task::Poll::Ready(())
                }
                std::task::Poll::Ready(_) | std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }),
    )
    .await
    .expect("backup listener route selection timeout");
    let offer = push::Offer::new(failover_path, source.name());
    let publish = kio::wait(|waiter| producer_switch.poll_publish(&offer, &source, waiter))
        .await
        .expect("publish failover");
    let incoming = tokio::select! {
        incoming = kio::clock::timeout(Duration::from_secs(10), backup.accept()) => {
            incoming.expect("backup listener timeout")
        }
        result = kio::clock::timeout(Duration::from_secs(10), publish.closed()) => {
            panic!("failover publish ended before backup listener: {result:?}")
        }
    };
    let mut subscriber = incoming.accept(push::Tune::default());
    let mut group = subscriber
        .recv_group()
        .await
        .expect("receive failover group")
        .expect("failover group");
    assert_eq!(
        &group
            .read_frame()
            .await
            .expect("read failover frame")
            .expect("failover frame")
            .payload[..],
        b"failover"
    );
    assert!(
        group
            .read_frame()
            .await
            .expect("read failover end")
            .is_none()
    );
    assert!(
        subscriber
            .recv_group()
            .await
            .expect("read failover track end")
            .is_none()
    );
    kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("failover completion timeout")
        .expect("failover completion");

    assert!(
        kio::clock::timeout(Duration::from_millis(100), routes.next())
            .await
            .is_err(),
        "push tracks are absent from broadcast route announcements"
    );
    drop(producers);
    drop(producer_link);
    drop(backup_link);
    stop_anycast_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_buffer_bounds_pending_groups() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node_with_limits(128, moq_relay::Size::from(4 << 10)).await;
    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("buffered").expect("listener path"),
        ))
        .expect("listener claim");
    let (_producer_link, producer_port, _producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
            .await
            .expect("producer link");
    let mut sources = Vec::new();
    let mut subscribers = Vec::new();
    for index in 0..64u8 {
        let source = moq_net::broadcast::Info::new()
            .produce()
            .create_track(
                "video",
                Info::default()
                    .with_timescale(moq_net::Timescale::MILLI)
                    .with_max_age(None),
            )
            .expect("buffered source");
        let offer = push::Offer::new(
            moq_net::Path::new(&format!("buffered/track-{index}")).expect("offer path"),
            source.name(),
        );
        let publish = producer_port
            .publish(offer, &source)
            .expect("publish buffered track");
        let incoming = kio::clock::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("buffered listener timeout");
        let subscriber = incoming.accept(
            push::Tune::default()
                .with_max_delay(None)
                .with_order(Order::Ascending),
        );
        kio::clock::timeout(Duration::from_secs(10), publish.accepted())
            .await
            .expect("buffered acceptance timeout")
            .expect("buffered push refusal");
        sources.push(source);
        subscribers.push((subscriber, publish));
    }
    for (index, source) in sources.iter().enumerate() {
        #[allow(deprecated)]
        source
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(index as u64).expect("timestamp"),
                vec![index as u8; 16 << 10],
            ))
            .expect("buffered group")
            .finish()
            .expect("finish buffered group");
    }
    let mut finished = Vec::new();
    for source in sources {
        #[allow(deprecated)]
        finished.push(source.finish().expect("finish buffered source"));
    }
    let mut seen = Vec::new();
    for (index, (mut subscriber, publish)) in subscribers.into_iter().enumerate() {
        if let Some(mut group) = subscriber
            .recv_group()
            .await
            .expect("receive buffered group")
        {
            // Pressure can shed the only frame after the group was announced.
            // MoQ reports that loss as Evicted instead of skipping the group.
            match group.read_frame().await {
                Err(moq_net::Error::Stream(moq_net::StreamError::Evicted)) => {}
                Ok(Some(frame)) => {
                    assert_eq!(&frame.payload[..], &[index as u8; 16 << 10]);
                    assert!(
                        group
                            .read_frame()
                            .await
                            .expect("buffered frame end")
                            .is_none()
                    );
                    seen.push(index);
                }
                other => panic!("expected one buffered frame or eviction, got {other:?}"),
            }
            assert!(
                subscriber
                    .recv_group()
                    .await
                    .expect("buffered track end")
                    .is_none()
            );
        }
        kio::clock::timeout(Duration::from_secs(10), publish.closed())
            .await
            .expect("buffered completion timeout")
            .expect("buffered completion");
    }
    assert!(!seen.is_empty(), "push buffer dropped every group");
    assert!(
        seen.len() < 64,
        "push buffer retained every group: {seen:?}"
    );
    stop_anycast_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_and_listen_grants_are_directional() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node().await;

    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let _listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused").expect("listener path"),
        ))
        .expect("listener claim");
    let (_publisher_link, publisher_port, _publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("publisher link");
    let (source, _finished) = anycast_source(b"unauthorized-push");
    let offer = push::Offer::new(
        moq_net::Path::new("refused/push").expect("offer path"),
        source.name(),
    );
    let publish = publisher_port
        .publish(offer, &source)
        .expect("unauthorized publish setup");
    let result = kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("unauthorized push timeout");
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNAUTHORIZED))
        ),
        "a listen-only grant published unexpectedly: {result:?}"
    );

    let (_denied_listener_link, _denied_listener_port, denied_listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
            .await
            .expect("push-only listener link");
    let _denied_listener = denied_listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused-listen").expect("denied listener path"),
        ))
        .expect("denied listener claim");
    let (_all_publisher_link, all_publisher_port, _all_publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, true))
            .await
            .expect("all-rights publisher link");
    let (source, _finished) = anycast_source(b"unauthorized-listen");
    let offer = push::Offer::new(
        moq_net::Path::new("refused-listen/push").expect("denied offer path"),
        source.name(),
    );
    let publish = all_publisher_port
        .publish(offer, &source)
        .expect("denied listen publish setup");
    let result = kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("denied listen timeout");
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNROUTABLE))
        ),
        "a push-only grant listened unexpectedly: {result:?}"
    );
    stop_anycast_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_nodes_use_mtls_jwt_and_prefer_the_cheaper_local_route() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");
    let jwt = tenant_jwt(&signing);
    let token_file = dir.path().join("upstream.jwt");
    std::fs::write(&token_file, &jwt).expect("write upstream token");

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let upstream_identity = mesh.nodes.get("upstream").expect("upstream identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let unlisted_identity = mesh.nodes.get("unlisted").expect("unlisted identity");
    let revoked_identity = mesh.nodes.get("revoked").expect("revoked identity");
    let revoked_intermediate = mesh
        .nodes
        .get("revoked-intermediate")
        .expect("revoked intermediate identity");

    let local_config_path = dir.path().join("local-inbound.toml");
    std::fs::write(
        &local_config_path,
        format!(
            "auth_key = {auth_key:?}\nmesh_ca = [{mesh_root:?}]\npeer_cert = {peer_cert:?}\npeer_key = {peer_key:?}\ncluster_listen = \"127.0.0.1:0\"\n\n[listen]\nbind = \"127.0.0.1:0\"\n[listen.tls]\ncert = [{public_cert:?}]\nkey = [{public_key:?}]\n\n[[peer]]\nid = \"edge\"\nroot = \"tenant-a\"\ncert_hashes = [{edge_hash:?}]\n",
            auth_key = auth_key.display(),
            mesh_root = mesh.root.display(),
            peer_cert = local_identity.cert.display(),
            peer_key = local_identity.key.display(),
            public_cert = local_identity.public_cert.display(),
            public_key = local_identity.public_key.display(),
            edge_hash = edge_identity.hash,
        ),
    )
    .expect("write inbound-only node config");
    let local_cli = crate::Cli {
        config: Some(local_config_path),
        ..Default::default()
    };
    let local_config = local_cli.resolve().expect("resolve local node");
    let local = start_node(local_config).await;

    let mut upstream_cli = node_cli(upstream_identity, &mesh, &auth_key);
    upstream_cli
        .peers
        .push(inbound_endpoint("edge", &edge_identity.hash));
    let upstream_config = upstream_cli.resolve().expect("resolve upstream node");
    let upstream = start_node(upstream_config).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.token_file = Some(token_file);
    edge_cli.upstreams.push(crate::Endpoint {
        url: Some(format!(
            "https://localhost:{}/tenant-a",
            upstream.public.port()
        )),
        cost: Some(10),
        ..Default::default()
    });
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        root: Some("tenant-a".into()),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        ..Default::default()
    });
    edge_cli.revoked_certs.insert(revoked_identity.hash.clone());
    edge_cli
        .revoked_certs
        .insert(mesh.intermediate_hash.clone());
    // Configure inbound-only admissions through the normal CLI/config path.
    edge_cli
        .peers
        .push(inbound_endpoint("revoked", &revoked_identity.hash));
    edge_cli.peers.push(inbound_endpoint(
        "revoked-intermediate",
        &revoked_intermediate.hash,
    ));
    let edge_config = edge_cli.resolve().expect("resolve edge node");
    let policy = edge_config.policy.clone();
    let edge = start_node(edge_config).await;

    // TLS rejects a client signed by another CA before admission sees it.
    let wrong_ca = {
        let mut root_params = CertificateParams::new(Vec::new()).expect("wrong root params");
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_key =
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("wrong root key");
        let issuer = Issuer::new(root_params, root_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("wrong leaf key");
        let params = CertificateParams::new(["localhost".to_owned()]).expect("wrong leaf params");
        let cert = params.signed_by(&key, &issuer).expect("wrong leaf cert");
        let cert_path = dir.path().join("wrong-ca.pem");
        let key_path = dir.path().join("wrong-ca.key");
        std::fs::write(&cert_path, cert.pem()).expect("write wrong leaf");
        std::fs::write(
            &key_path,
            pem::encode(&pem::Pem::new("PRIVATE KEY", key.serialized_der())),
        )
        .expect("write wrong leaf key");
        IdentityFiles {
            cert: cert_path.clone(),
            key: key_path.clone(),
            public_cert: cert_path,
            public_key: key_path,
            hash: String::new(),
        }
    };
    assert!(
        connect_cluster(&mesh.root, &wrong_ca, edge.cluster)
            .await
            .is_err(),
        "wrong-CA client is rejected by the mTLS listener"
    );
    assert!(
        connect_cluster(&mesh.root, unlisted_identity, edge.cluster)
            .await
            .is_err(),
        "unlisted leaf is rejected by in-process admission"
    );
    assert!(
        cluster_request(&mesh.root, local_identity, edge.cluster, Some(&jwt))
            .await
            .is_err(),
        "a valid JWT cannot be combined with a listed mTLS peer"
    );
    let listed = connect_cluster(&mesh.root, local_identity, edge.cluster)
        .await
        .expect("listed, unrevoked leaf is admitted");
    let overlapping = connect_cluster(&mesh.root, local_identity, edge.cluster)
        .await
        .expect("overlapping reconnect is admitted");
    assert!(listed.poll_closed(&kio::Waiter::noop()).is_pending());
    assert!(overlapping.poll_closed(&kio::Waiter::noop()).is_pending());
    let expires = kio::clock::wall() + Duration::from_secs(3600);
    let mut rules = policy.rules();
    rules.deadlines.insert(local_identity.hash.clone(), expires);
    policy.replace(rules.clone());
    assert!(listed.poll_closed(&kio::Waiter::noop()).is_pending());
    assert!(overlapping.poll_closed(&kio::Waiter::noop()).is_pending());
    rules.revoked.insert(local_identity.hash.clone());
    policy.replace(rules);
    for session in [listed, overlapping] {
        let _ = kio::clock::timeout(
            Duration::from_secs(10),
            kio::wait(|waiter| session.poll_closed(waiter)),
        )
        .await
        .expect("revocation must close each live session");
    }
    assert!(
        connect_cluster(&mesh.root, local_identity, edge.cluster)
            .await
            .is_err(),
        "revoked peer cannot reconnect"
    );
    assert!(
        connect_cluster(&mesh.root, revoked_identity, edge.cluster)
            .await
            .is_err(),
        "revoked leaf is rejected by in-process admission"
    );
    assert!(
        connect_cluster(&mesh.root, revoked_intermediate, edge.cluster)
            .await
            .is_err(),
        "revoked intermediate is rejected by in-process admission"
    );

    let mut routes = edge.origin.consume().routes();
    let upstream_client = tenant_client(&mesh.root, &jwt);
    let (_upstream_session, _upstream_route, upstream_track) =
        publish_live(upstream_client, upstream.public, b"upstream-route").await;

    let upstream_cost = kio::clock::timeout(Duration::from_secs(10), async {
        while let Some(event) = routes.next().await {
            if event.announce.prefix.as_str() == "tenant-a/cam"
                && matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                )
            {
                return Some(event.announce.route.cost().value());
            }
        }
        None
    })
    .await
    .expect("edge route timeout")
    .expect("edge route announcement");
    assert_eq!(
        upstream_cost, 11,
        "the edge is connected to the configured higher-cost upstream route"
    );

    // Three real JWT subscribers consume the same cached upstream broadcast.
    let mut viewers = Vec::new();
    for _ in 0..3 {
        viewers.push(
            connect_viewer(&mesh.root, &jwt, edge.public)
                .await
                .expect("connect tenant viewer"),
        );
    }
    let mut upstream_demand = upstream_track.clone();
    let demand = kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
        .await
        .expect("upstream demand");
    assert!(
        demand.is_some(),
        "three JWT subscribers share one upstream subscription"
    );
    for (_, _, subscriber) in &mut viewers {
        let mut group = subscriber
            .recv_group()
            .await
            .expect("viewer group")
            .expect("viewer track open");
        let frame = group
            .read_frame()
            .await
            .expect("viewer frame")
            .expect("frame");
        assert_eq!(&frame.payload[..], b"upstream-route");
    }
    drop(viewers);
    let idle = kio::clock::timeout(Duration::from_secs(10), async {
        loop {
            if kio::wait(|waiter| upstream_demand.poll_subscription_changed(waiter))
                .await
                .expect("idle demand")
                .is_none()
            {
                return true;
            }
        }
    })
    .await
    .expect("idle demand timeout");
    assert!(idle, "idle viewers close the upstream subscription");

    let local_client = tenant_client(&mesh.root, &jwt);
    let (_local_session, _local_route, _local_track) =
        publish_live(local_client, local.public, b"local-route").await;
    let local_cost = kio::clock::timeout(Duration::from_secs(10), async {
        while let Some(event) = routes.next().await {
            if event.announce.prefix.as_str() == "tenant-a/cam"
                && matches!(
                    event.kind,
                    RouteKind::Start | RouteKind::Update | RouteKind::Restart
                )
                && event.announce.route.cost().value() == LOCAL_COST + 1
            {
                return Some(event.announce.route.cost().value());
            }
        }
        None
    })
    .await
    .expect("local route timeout")
    .expect("local route announcement");
    assert_eq!(
        local_cost,
        LOCAL_COST + 1,
        "the cheaper local mTLS route replaces the upstream route"
    );

    let (_viewer_session, _viewer_origin, mut viewer) =
        connect_viewer(&mesh.root, &jwt, edge.public)
            .await
            .expect("connect local viewer");
    let mut group = viewer
        .recv_group()
        .await
        .expect("local viewer group")
        .expect("local viewer track open");
    let frame = group
        .read_frame()
        .await
        .expect("local viewer frame")
        .expect("local frame");
    assert_eq!(&frame.payload[..], b"local-route");

    stop_node(edge).await;
    stop_node(upstream).await;
    stop_node(local).await;
}

#[tokio::test]
async fn tcp_proxy_bridge_preserves_large_payloads_and_half_close() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-test").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial test tunnel");
    let incoming = acceptor.accept().await;
    let (far_send, far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let dial_recv = answer.accepted().await.expect("accept test tunnel");

    let bind_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test dial listener");
    let dial_user = tokio::net::TcpStream::connect(bind_listener.local_addr().unwrap())
        .await
        .expect("connect test dial listener");
    let (proxy_client, _) = bind_listener
        .accept()
        .await
        .expect("accept test dial client");

    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test target listener");
    let target_connector = tokio::net::TcpStream::connect(target_listener.local_addr().unwrap())
        .await
        .expect("connect test target");
    let (target_user, _) = target_listener.accept().await.expect("accept test target");

    let left = tokio::spawn(crate::bridge_tcp_tunnel(
        crate::proxy::ProxyTcp::new(proxy_client).unwrap(),
        dialed.send,
        dial_recv,
    ));
    let right = tokio::spawn(crate::bridge_tcp_tunnel(
        crate::proxy::ProxyTcp::new(target_connector).unwrap(),
        far_send,
        far_recv,
    ));

    let payload = vec![0x5a; 1024 * 1024];
    let response = b"response after request EOF";
    let (mut dial_user, mut target_user) = (dial_user, target_user);
    dial_user
        .write_all(&payload)
        .await
        .expect("write large payload");
    dial_user.shutdown().await.expect("half-close request");
    let mut received = vec![0; payload.len()];
    target_user
        .read_exact(&mut received)
        .await
        .expect("read large payload");
    assert_eq!(received, payload);
    let mut eof = Vec::new();
    target_user
        .read_to_end(&mut eof)
        .await
        .expect("read request EOF");
    assert!(eof.is_empty());
    target_user
        .write_all(response)
        .await
        .expect("write response");
    target_user.shutdown().await.expect("half-close response");
    let mut got = vec![0; response.len()];
    dial_user.read_exact(&mut got).await.expect("read response");
    assert_eq!(got, response);

    left.await.expect("dial bridge task");
    right.await.expect("expose bridge task");
}

#[tokio::test]
async fn tcp_proxy_reports_reset_and_refused_expose_target() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-refused").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    // Reserve the port without listening, so no other test can take it.
    let target = tokio::net::TcpSocket::new_v4().unwrap();
    target.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let target_addr = target.local_addr().unwrap();
    let runtime = crate::ExposeRuntime {
        acceptor,
        target: target_addr.to_string(),
        permits: Arc::new(tokio::sync::Semaphore::new(1)),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| crate::run_expose(runtime, workers).await,
    ));

    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial refused target");
    let mut answer = dialed.answer;
    assert_eq!(
        answer.accepted().await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    task.abort();

    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-reset").expect("reset path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim reset path");
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial reset tunnel");
    let incoming = acceptor.accept().await;
    let (mut far_send, _far_recv) = incoming.accept();
    let mut answer = dialed.answer;
    let mut recv = answer.accepted().await.expect("accept reset tunnel");
    far_send.reset(7);
    let error = recv
        .read_chunk(16)
        .await
        .expect_err("remote reset must reach dialer");
    assert!(matches!(error, kixel_net::stream::Error::Reset(_)));
}

#[tokio::test]
async fn tcp_proxy_refuses_connections_over_the_mapping_limit() {
    kio::clock::host_time();
    let (switch, timers) = stream::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = KixelPath::new("tcp-capacity").expect("test path");
    let acceptor = switch
        .accept(stream::Claim::new(path.clone()))
        .expect("claim test path");
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut targets = Vec::with_capacity(crate::PROXY_MAX_CONNECTIONS);
        for _ in 0..crate::PROXY_MAX_CONNECTIONS {
            targets.push(target_listener.accept().await.expect("accept target").0);
        }
        std::future::pending::<()>().await;
        #[allow(unreachable_code)]
        targets
    });
    let runtime = crate::ExposeRuntime {
        acceptor,
        target: target_addr.to_string(),
        permits: Arc::new(tokio::sync::Semaphore::new(crate::PROXY_MAX_CONNECTIONS)),
    };
    let task = tokio::spawn(crate::proxy::serve(
        moq_relay::shutdown::Observer::disabled(),
        async move |workers| crate::run_expose(runtime, workers).await,
    ));

    let mut held = Vec::with_capacity(crate::PROXY_MAX_CONNECTIONS);
    for _ in 0..crate::PROXY_MAX_CONNECTIONS {
        let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
            .await
            .expect("dial capacity tunnel");
        let mut answer = dialed.answer;
        let recv = answer.accepted().await.expect("capacity tunnel accepted");
        held.push((dialed.send, recv));
    }
    let dialed = kio::wait(|waiter| switch.poll_dial(&stream::Dial::new(path.clone()), waiter))
        .await
        .expect("dial over-capacity tunnel");
    let mut answer = dialed.answer;
    let error = answer
        .accepted()
        .await
        .expect_err("over-capacity tunnel must be refused");
    assert_eq!(
        error,
        kixel_net::stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    drop(held);
    task.abort();
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_two_mtls_kixel_nodes() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp";
    let payload = vec![0x37; 1024 * 1024];
    let response = b"response after request EOF".to_vec();
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream target");
    let target_addr = target_listener.local_addr().expect("target address");
    let expected_payload = payload.clone();
    let expected_response = response.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let (mut target, _) = target_listener
                .accept()
                .await
                .expect("accept upstream target");
            let mut received = Vec::new();
            if target.read_to_end(&mut received).await.is_err() {
                continue;
            }
            if received.is_empty() {
                continue;
            }
            assert_eq!(received, expected_payload);
            target
                .write_all(&expected_response)
                .await
                .expect("write proxied response");
            target.shutdown().await.expect("half-close upstream target");
            break;
        }
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, path).await;

    let mut client = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(bind_addr),
    )
    .await
    .expect("dial listener timeout")
    .expect("connect dial listener");
    client
        .write_all(&payload)
        .await
        .expect("write proxy payload");
    client.shutdown().await.expect("half-close proxy request");
    let mut got = vec![0; response.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut got))
        .await
        .expect("proxy response timeout")
        .expect("read proxy response");
    assert_eq!(got, response);
    target_task.await.expect("target task");

    stop_node(edge).await;
    tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp-refuse";
    let ready_path = "tcp-ready";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_task = target_hits.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let _ = target_listener.accept().await;
            target_hits_task.fetch_add(1, Ordering::Relaxed);
        }
    });
    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: ready_path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "edge",
        &edge_identity.hash,
        ready_path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        accept: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, ready_path).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while target_hits.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ready target connection timeout");
    let ready_hits = target_hits.load(Ordering::Relaxed);
    wait_for_refused_tunnel(&edge, path).await;

    expect_reset(bind_addr).await;
    assert_eq!(
        target_hits.load(Ordering::Relaxed),
        ready_hits,
        "refused peer reached target"
    );

    stop_node(edge).await;
    stop_node(local).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp-default-scope";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (target_hit, target_seen) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let _ = target_listener.accept().await;
        let _ = target_hit.send(());
    });
    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    edge_cli
        .peers
        .push(inbound_tunnel_endpoint("local", &local_identity.hash, path));
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];

    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", edge.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(edge_identity.hash.clone())],
        ..Default::default()
    });
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;
    wait_for_peer(&local).await;
    wait_for_refused_tunnel(&edge, path).await;

    expect_reset(bind_addr).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target_seen)
            .await
            .is_err(),
        "default outbound scope reached target"
    );

    stop_node(local).await;
    stop_node(edge).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_proxy_crosses_an_embedded_kixel_relay_hop() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "tcp-hop";
    let payload = b"payload across embedded kixel relay";
    let response = b"hop response";
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_addr = target_listener.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        loop {
            let (mut target, _) = target_listener.accept().await.expect("accept target");
            let mut received = Vec::new();
            if target.read_to_end(&mut received).await.is_err() || received.is_empty() {
                continue;
            }
            assert_eq!(received, payload);
            target
                .write_all(response)
                .await
                .expect("write target response");
            target.shutdown().await.expect("half-close target");
            break;
        }
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let middle_identity = mesh.nodes.get("upstream").expect("middle identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: target_addr.to_string(),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "middle",
        &middle_identity.hash,
        path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve expose node")).await;

    let mut middle_cli = node_cli(middle_identity, &mesh, &auth_key);
    middle_cli.kixel = Some(true);
    middle_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", local.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    middle_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let middle = start_node(middle_cli.resolve().expect("resolve relay hop")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: Some(format!("moql://localhost:{}/", middle.cluster.port())),
        cert_hashes: vec![crate::CertificateHash::Text(middle_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&middle).await;
    wait_for_tunnel(&middle, path).await;
    wait_for_peer(&edge).await;
    wait_for_tunnel(&edge, path).await;

    let mut client = tokio::net::TcpStream::connect(bind_addr)
        .await
        .expect("connect dial listener");
    client.write_all(payload).await.expect("write payload");
    client.shutdown().await.expect("half-close request");
    let mut got = vec![0; response.len()];
    client.read_exact(&mut got).await.expect("read response");
    assert_eq!(got, response);
    target_task.await.expect("target task");

    stop_node(edge).await;
    stop_node(middle).await;
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_two_mtls_kixel_nodes() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        for _ in 0..2 {
            let (size, source) = target
                .recv_from(&mut packet)
                .await
                .expect("receive target packet");
            target
                .send_to(&packet[..size], source)
                .await
                .expect("echo target packet");
        }
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    let other_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind second UDP client");
    let payload = b"udp across kixel";
    let other_payload = b"second client stays isolated";
    client
        .send_to(payload, bind_addr)
        .await
        .expect("send UDP proxy packet");
    other_client
        .send_to(other_payload, bind_addr)
        .await
        .expect("send second UDP proxy packet");
    let mut received = [0_u8; 128];
    let (size, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    let (size, _) = tokio::time::timeout(
        Duration::from_secs(10),
        other_client.recv_from(&mut received),
    )
    .await
    .expect("second UDP proxy response timeout")
    .expect("receive second UDP proxy response");
    assert_eq!(&received[..size], other_payload);

    target_task.await.expect("target task");
    stop_node(edge).await;
    tokio::net::UdpSocket::bind(bind_addr)
        .await
        .expect("dial port released at shutdown");
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_crosses_an_embedded_kixel_relay_hop() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp-hop";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        let (size, source) = target
            .recv_from(&mut packet)
            .await
            .expect("receive target packet");
        target
            .send_to(&packet[..size], source)
            .await
            .expect("send target response");
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let middle_identity = mesh.nodes.get("upstream").expect("middle identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli.peers.push(inbound_tunnel_endpoint(
        "middle",
        &middle_identity.hash,
        path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut middle_cli = node_cli(middle_identity, &mesh, &auth_key);
    middle_cli.kixel = Some(true);
    middle_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    middle_cli
        .peers
        .push(inbound_tunnel_endpoint("edge", &edge_identity.hash, path));
    let middle = start_node(middle_cli.resolve().expect("resolve relay hop")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", middle.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(middle_identity.hash.clone())],
        dial: crate::PrefixInput::One(path.into()),
        accept: crate::PrefixInput::One(path.into()),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&middle).await;
    wait_for_flow(&middle, path).await;
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    let payload = b"udp across embedded relay";
    client
        .send_to(payload, bind_addr)
        .await
        .expect("send UDP proxy packet");
    let mut received = [0_u8; 128];
    let (size, _) = tokio::time::timeout(Duration::from_secs(10), client.recv_from(&mut received))
        .await
        .expect("UDP proxy response timeout")
        .expect("receive UDP proxy response");
    assert_eq!(&received[..size], payload);
    target_task.await.expect("target task");

    stop_node(edge).await;
    stop_node(middle).await;
    stop_node(local).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_refuses_a_peer_without_inbound_dial_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp-refuse-inbound";
    let ready_path = "udp-ready-inbound";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_task = target_hits.clone();
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        loop {
            let (size, source) = target
                .recv_from(&mut packet)
                .await
                .expect("receive target packet");
            target_hits_task.fetch_add(1, Ordering::Relaxed);
            target
                .send_to(&packet[..size], source)
                .await
                .expect("echo target packet");
        }
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    for path in [path, ready_path] {
        local_cli.expose.push(crate::config::ExposeMappingFile {
            protocol: None,
            path: path.into(),
            target: format!("udp://{target_addr}"),
        });
    }
    local_cli.peers.push(inbound_tunnel_endpoint(
        "edge",
        &edge_identity.hash,
        ready_path,
    ));
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;

    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", local.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(local_identity.hash.clone())],
        dial: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        accept: crate::PrefixInput::Many(vec![path.into(), ready_path.into()]),
        ..Default::default()
    });
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];
    wait_for_peer(&edge).await;
    wait_for_flow(&edge, ready_path).await;
    wait_for_refused_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    client
        .send_to(b"must be refused", bind_addr)
        .await
        .expect("send refused UDP packet");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        target_hits.load(Ordering::Relaxed),
        0,
        "refused UDP reached target"
    );

    stop_node(edge).await;
    stop_node(local).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_proxy_refuses_an_outbound_peer_with_default_empty_scope() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");

    let path = "udp-default-scope";
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP target");
    let target_addr = target.local_addr().expect("target address");
    let (target_hit, target_seen) = tokio::sync::oneshot::channel();
    let target_task = tokio::spawn(async move {
        let mut packet = [0_u8; 65_535];
        let (_, source) = target
            .recv_from(&mut packet)
            .await
            .expect("receive target packet");
        let _ = target.send_to(&packet, source).await;
        let _ = target_hit.send(());
    });

    let local_identity = mesh.nodes.get("local").expect("local identity");
    let edge_identity = mesh.nodes.get("edge").expect("edge identity");
    let mut edge_cli = node_cli(edge_identity, &mesh, &auth_key);
    edge_cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: path.into(),
        bind: "udp://127.0.0.1:0".into(),
    });
    edge_cli
        .peers
        .push(inbound_tunnel_endpoint("local", &local_identity.hash, path));
    let edge = start_node(edge_cli.resolve().expect("resolve UDP dial node")).await;
    let bind_addr = edge.bound[0];

    let mut local_cli = node_cli(local_identity, &mesh, &auth_key);
    local_cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: path.into(),
        target: format!("udp://{target_addr}"),
    });
    local_cli.peers.push(crate::Endpoint {
        url: format!("moql://localhost:{}/", edge.cluster.port()).into(),
        cert_hashes: vec![crate::CertificateHash::Text(edge_identity.hash.clone())],
        ..Default::default()
    });
    let local = start_node(local_cli.resolve().expect("resolve UDP expose node")).await;
    wait_for_peer(&local).await;
    wait_for_refused_flow(&edge, path).await;

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind UDP client");
    client
        .send_to(b"must be refused", bind_addr)
        .await
        .expect("send refused UDP packet");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target_seen)
            .await
            .is_err(),
        "default outbound scope reached target"
    );

    stop_node(local).await;
    stop_node(edge).await;
    target_task.abort();
}

fn proxy_cli(dir: &Path) -> crate::Cli {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let mesh = mesh_files(dir);
    let auth_key = dir.join("auth.jwk");
    SigningKey::generate(Algorithm::EdDSA, None)
        .unwrap()
        .verifying()
        .unwrap()
        .to_file(&auth_key)
        .unwrap();
    node_cli(&mesh.nodes["local"], &mesh, &auth_key)
}

#[tokio::test]
async fn proxy_tcp_resets_refused_answers_and_over_capacity_clients() {
    let dir = tempfile::tempdir().unwrap();
    let mut cli = proxy_cli(dir.path());
    cli.dial.push(crate::config::DialMappingFile {
        protocol: None,
        path: "held".into(),
        bind: "127.0.0.1:0".into(),
    });
    let node = start_node(cli.resolve().unwrap()).await;
    let addr = node.bound[0];
    let acceptor = node
        .tunnels
        .as_ref()
        .unwrap()
        .accept(stream::Claim::new(KixelPath::new("held").unwrap()))
        .unwrap();
    tokio::join!(expect_reset(addr), async {
        acceptor.accept().await.refuse(stream::RefuseCode::REFUSED);
    });
    let mut pending = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _unanswered = acceptor.accept().await;
    let mut held = Vec::new();
    for _ in 1..crate::PROXY_MAX_CONNECTIONS {
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        held.push((client, acceptor.accept().await.accept()));
    }
    expect_reset(addr).await;
    let (client, (send, _)) = &mut held[0];
    assert_eq!(send.write(b"partial").await.unwrap(), 7);
    let mut data = [0; 7];
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"partial");
    stop_node(node).await;
    for client in held
        .iter_mut()
        .map(|(client, _)| client)
        .chain([&mut pending])
    {
        assert_eq!(
            client.read(&mut [0]).await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .expect("shutdown with live tunnels");
}

async fn dial_flow(
    node: &RunningNode,
    path: &str,
    protocol: &str,
) -> Result<kixel_net::datagram::Flow, stream::Error> {
    let dial = stream::Dial::new(KixelPath::new(path).unwrap()).with_protocol(protocol);
    let mut dialing = node.flows.as_ref().unwrap().dial(dial, None).await?;
    kio::wait(|waiter| dialing.poll_accepted(waiter)).await
}

#[tokio::test]
async fn proxy_udp_refuses_unsupported_protocol_failed_setup_and_excess_flows() {
    let dir = tempfile::tempdir().unwrap();
    let mut cli = proxy_cli(dir.path());
    let service = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: "limit".into(),
        target: format!("udp://{}", service.local_addr().unwrap()),
    });
    cli.expose.push(crate::config::ExposeMappingFile {
        protocol: None,
        path: "invalid".into(),
        target: "udp://localhost:53".into(),
    });
    let mut config = cli.resolve().unwrap();
    // Inject a deterministic resolver failure after upfront HOST:PORT validation.
    config.proxy.expose[1].target = "bad-address".into();
    let node = start_node(config).await;
    assert_eq!(
        dial_flow(&node, "limit", "ip").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::UNSUPPORTED_PROTOCOL)
    );
    assert_eq!(
        dial_flow(&node, "invalid", "udp").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::REFUSED)
    );
    let mut held = Vec::new();
    for _ in 0..crate::udp::UDP_MAX_SESSIONS {
        held.push(dial_flow(&node, "limit", "udp").await.unwrap());
    }
    assert_eq!(
        dial_flow(&node, "limit", "udp").await.unwrap_err(),
        stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
    );
    stop_node(node).await;
    for flow in held {
        assert!(
            kio::wait(|waiter| flow.poll_recv(waiter))
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn proxy_fatal_error_or_panic_stops_node_and_releases_listeners() {
    for panic in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cli = proxy_cli(dir.path());
        cli.dial.push(crate::config::DialMappingFile {
            protocol: None,
            path: "fatal".into(),
            bind: "udp://127.0.0.1:0".into(),
        });
        let config = cli.resolve().unwrap();
        let relay = moq_relay::Relay::load(config.relay).await.unwrap();
        let mut proxies = crate::spawn_proxies(&config.proxy, &relay).await.unwrap();
        let addr = proxies.bound[0];
        let ready = relay.ready();
        proxies.tasks.spawn(async move {
            ready.wait().await.unwrap();
            assert!(!panic, "injected panic");
            anyhow::bail!("injected failure")
        });
        let error = crate::run_node(relay, config.policy, proxies)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains(if panic {
            "injected panic"
        } else {
            "injected failure"
        }));
        tokio::net::UdpSocket::bind(addr)
            .await
            .expect("fatal shutdown");
    }
}
