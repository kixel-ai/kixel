//! End-to-end invariants for the node policy and relay topology.
//!
//! The first `cache` tests use moq-relay's in-memory network. This keeps the tests
//! deterministic while still running the real origin, cache, route, and peer
//! drivers. The admission tests exercise the same requests the QUIC listeners
//! hand to the embedded decider.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};

use moq_auth::{Algorithm, SigningKey};
use moq_net::group;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};

mod admission;
mod anycast;
mod cache;
mod lifecycle;
mod proxy;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

async fn within<T>(label: &str, fut: impl std::future::Future<Output = T>) -> T {
    kio::clock::timeout(TEST_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("{label} timed out"))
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
    for name in [
        "local", "upstream", "edge", "unlisted", "revoked", "a", "b", "c", "d", "primary", "backup",
    ] {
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

/// The CA, node identities, and tenant key that the nodes of one test share.
struct Fixture {
    dir: tempfile::TempDir,
    mesh: MeshFiles,
    signing: SigningKey,
    auth_key: PathBuf,
}

impl Fixture {
    fn new() -> Self {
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
        Self {
            dir,
            mesh,
            signing,
            auth_key,
        }
    }

    fn identity(&self, name: &str) -> &IdentityFiles {
        self.mesh.nodes.get(name).expect("node identity")
    }

    /// A node running as `name`, on ports of its own.
    fn cli(&self, name: &str) -> crate::Cli {
        let identity = self.identity(name);
        crate::Cli {
            listen: Some("127.0.0.1:0".into()),
            listen_cert: Some(identity.public_cert.clone()),
            listen_key: Some(identity.public_key.clone()),
            cluster_listen: Some("127.0.0.1:0".into()),
            auth_key: Some(self.auth_key.clone()),
            mesh_ca: vec![self.mesh.root.clone()],
            peer_cert: Some(identity.cert.clone()),
            peer_key: Some(identity.key.clone()),
            ..Default::default()
        }
    }
}

struct RunningNode {
    udp_sessions: Vec<crate::udp::Sessions>,
    auth: moq_relay::auth::Auth,
    policy: crate::Policy,
    bound: Vec<std::net::SocketAddr>,
    origin: moq_net::origin::Producer,
    public: std::net::SocketAddr,
    cluster: std::net::SocketAddr,
    trigger: moq_relay::shutdown::Trigger,
    shutdown: moq_relay::shutdown::Observer,
    relay: tokio::task::JoinHandle<anyhow::Result<()>>,
    peers: moq_relay::cluster::Peers,
    tunnels: Option<moq_relay::kixel::Tunnels>,
    flows: Option<moq_relay::kixel::Flows>,
    push: Option<moq_relay::kixel::Push>,
}

async fn start_node(config: crate::NodeConfig) -> RunningNode {
    let (builder, cluster_trigger) = crate::build_relay(config.relay);
    let relay = builder.load().await.expect("load kixel relay");
    let ready = relay.ready();
    let auth = relay.auth().clone();
    let origin = relay.cluster().origin.clone();
    let public = relay.quic_addr().expect("public listener");
    let cluster = relay.cluster_addr().expect("cluster listener");
    let trigger = relay.shutdown_trigger().clone();
    let shutdown = relay.shutdown().clone();
    let peers = relay.cluster().peers();
    let tunnels = relay
        .cluster()
        .kixel()
        .map(moq_relay::kixel::Kixel::tunnels);
    let flows = relay.cluster().kixel().map(moq_relay::kixel::Kixel::flows);
    let push = relay.cluster().kixel().map(moq_relay::kixel::Kixel::push);
    let proxies = crate::spawn_proxies(&config.proxy, &relay)
        .await
        .expect("start proxies");
    let udp_sessions = proxies.udp_sessions.clone();
    let bound = proxies.bound.clone();
    let policy = config.policy.clone();
    let relay_task = tokio::spawn(crate::run_node(
        relay,
        cluster_trigger,
        config.policy,
        proxies,
    ));
    ready.wait().await.expect("relay ready");
    RunningNode {
        udp_sessions,
        auth,
        policy,
        origin,
        public,
        cluster,
        trigger,
        shutdown,
        relay: relay_task,
        bound,
        peers,
        tunnels,
        flows,
        push,
    }
}

async fn stop_node(node: RunningNode) {
    drop(node.auth);
    node.trigger.start();
    node.relay
        .await
        .expect("relay task")
        .expect("relay shutdown");
}

fn tenant_client(root: &Path, jwt: &str) -> moq_tokio::Client {
    let mut config = moq_tokio::connect::Config::default();
    config.bind = Some("127.0.0.1:0".parse().expect("loopback bind"));
    config.version = vec!["moq-lite-07".parse().expect("lite-07")];
    config.tls.root = vec![root.to_owned()];
    config.tls.system_roots = Some(false);
    config
        .init(Default::default())
        .expect("init tenant client")
        .with_credentials(vec![jwt.parse().expect("JWT token")])
        .with_reconnect(false)
}

/// End a group whose one frame lasts a single tick of its track's timescale.
fn finish_group(group: group::Producer) {
    let end = group.start + 1;
    group.finish_at(end).expect("finish group");
}
