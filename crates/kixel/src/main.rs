//! The `kixel` node, a small policy wrapper around `moq-relay`.

use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LOCAL_COST: u64 = 1;
const UPSTREAM_COST: u64 = 2;

#[derive(Clone, Debug, Default)]
struct Cli {
    config: Option<PathBuf>,
    listen: Option<String>,
    cluster_listen: Option<String>,
    auth_key: Option<PathBuf>,
    mesh_ca: Vec<PathBuf>,
    peer_cert: Option<PathBuf>,
    peer_key: Option<PathBuf>,
    token_file: Option<PathBuf>,
    kixel: Option<bool>,
    upstreams: Vec<Endpoint>,
    peers: Vec<Endpoint>,
    revoked_certs: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum EndpointInput {
    Url(String),
    Object(Box<Endpoint>),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Endpoint {
    url: String,
    id: Option<String>,
    root: Option<String>,
    token_file: Option<PathBuf>,
    cost: Option<u64>,
    cert_hashes: Vec<CertificateHash>,
    publish: PrefixInput,
    subscribe: PrefixInput,
    dial: PrefixInput,
    accept: PrefixInput,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum CertificateHash {
    Text(String),
    Object { hash: String },
}
impl CertificateHash {
    fn as_str(&self) -> &str {
        match self {
            Self::Text(value) | Self::Object { hash: value } => value,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
enum PrefixInput {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}
impl PrefixInput {
    fn values(&self) -> &[String] {
        match self {
            Self::None => &[],
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
    fn is_empty(&self) -> bool {
        self.values().is_empty()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct FileSettings {
    auth_key: Option<PathBuf>,
    mesh_ca: Vec<PathBuf>,
    peer_cert: Option<PathBuf>,
    peer_key: Option<PathBuf>,
    token_file: Option<PathBuf>,
    kixel: Option<KixelSetting>,
    upstream: Vec<EndpointInput>,
    peer: Vec<EndpointInput>,
    revoked_certs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum KixelSetting {
    Bool(bool),
    Table { enabled: Option<bool> },
}

impl KixelSetting {
    fn enabled(&self) -> bool {
        match self {
            Self::Bool(enabled) => *enabled,
            Self::Table { enabled } => enabled.unwrap_or(false),
        }
    }
}

#[derive(Clone)]
struct Policy {
    auth_key: Option<moq_auth::VerifyingKey>,
    peers: Vec<PeerAdmission>,
    revoked_certs: BTreeSet<String>,
    kixel: bool,
    active: Arc<Mutex<HashMap<String, moq_auth::lease::Producer>>>,
}

#[derive(Clone, Debug)]
struct PeerAdmission {
    id: String,
    root: Option<String>,
    cert_hashes: BTreeSet<String>,
    publish: moq_net::Prefixes,
    subscribe: moq_net::Prefixes,
    dial: moq_net::Prefixes,
    accept: moq_net::Prefixes,
}

type PeerLease = (String, moq_auth::lease::Producer, moq_auth::lease::Consumer);
type AdmissionResult =
    std::result::Result<(moq_auth::Grant, Option<PeerLease>), moq_relay::auth::Error>;

impl Cli {
    fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = OsString>,
        I::IntoIter: Iterator<Item = OsString>,
    {
        let mut cli = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let arg = arg.to_string_lossy();
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg.as_ref(), None), |(name, value)| (name, Some(value)));
            let value = |args: &mut I::IntoIter| -> Result<String, String> {
                inline
                    .map(str::to_owned)
                    .or_else(|| {
                        args.next()
                            .map(|value| value.to_string_lossy().into_owned())
                    })
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            match name {
                "-h" | "--help" => return Err(help()),
                "-V" | "--version" => return Err(format!("kixel {VERSION}")),
                "--config" | "--file" => cli.config = Some(PathBuf::from(value(&mut args)?)),
                "--listen" => cli.listen = Some(value(&mut args)?),
                "--cluster-listen" => cli.cluster_listen = Some(value(&mut args)?),
                "--auth-key" => cli.auth_key = Some(PathBuf::from(value(&mut args)?)),
                "--mesh-ca" => cli.mesh_ca.push(PathBuf::from(value(&mut args)?)),
                "--peer-cert" => cli.peer_cert = Some(PathBuf::from(value(&mut args)?)),
                "--peer-key" => cli.peer_key = Some(PathBuf::from(value(&mut args)?)),
                "--token-file" => cli.token_file = Some(PathBuf::from(value(&mut args)?)),
                "--upstream" => cli.upstreams.push(Endpoint::from_url(value(&mut args)?)),
                "--peer" => cli.peers.push(Endpoint::from_url(value(&mut args)?)),
                "--revoked-cert" => {
                    cli.revoked_certs.insert(normalize_hash(&value(&mut args)?));
                }
                "--kixel" => {
                    cli.kixel = Some(match inline {
                        Some(value) => parse_bool(value)?,
                        None => true,
                    });
                }
                name if name.starts_with('-') => {
                    return Err(format!("error: unrecognized argument: {name}"));
                }
                _ => return Err(format!("error: unexpected argument: {name}")),
            }
        }
        Ok(cli)
    }

    fn resolve(self) -> Result<NodeConfig> {
        let (mut relay, mut file) = if let Some(path) = &self.config {
            load_file(path)?
        } else {
            (moq_relay::Config::default(), FileSettings::default())
        };
        if let Some(value) = self.listen {
            relay.listen.config.bind = Some(parse_bind(&value)?);
        }
        if let Some(value) = self.cluster_listen {
            relay.cluster.listen.bind = Some(parse_bind(&value)?);
        }
        if self.auth_key.is_some() {
            file.auth_key = self.auth_key;
        }
        if !self.mesh_ca.is_empty() {
            file.mesh_ca = self.mesh_ca;
        }
        if self.peer_cert.is_some() {
            file.peer_cert = self.peer_cert;
        }
        if self.peer_key.is_some() {
            file.peer_key = self.peer_key;
        }
        if self.token_file.is_some() {
            file.token_file = self.token_file;
        }
        if self.kixel.is_some() {
            file.kixel = self.kixel.map(KixelSetting::Bool);
        }
        if !self.upstreams.is_empty() {
            file.upstream = self
                .upstreams
                .into_iter()
                .map(|endpoint| EndpointInput::Object(Box::new(endpoint)))
                .collect();
        }
        if !self.peers.is_empty() {
            file.peer = self
                .peers
                .into_iter()
                .map(|endpoint| EndpointInput::Object(Box::new(endpoint)))
                .collect();
        }
        file.revoked_certs.extend(self.revoked_certs);

        let auth_key = file
            .auth_key
            .as_ref()
            .map(moq_auth::VerifyingKey::from_file)
            .transpose()
            .context("failed to load --auth-key")?;
        let kixel = file.kixel.as_ref().is_some_and(KixelSetting::enabled);
        if relay.cluster.listen.bind.is_some() {
            ensure!(!file.mesh_ca.is_empty(), "--cluster-listen needs --mesh-ca");
            ensure!(
                file.peer_cert.is_some() && file.peer_key.is_some(),
                "--cluster-listen needs --peer-cert and --peer-key"
            );
        }
        if let Some(cert) = file.peer_cert.clone() {
            relay.cluster.listen.cert = vec![cert.clone()];
            relay.connect.tls.cert = Some(cert.clone());
            if relay.listen.config.tls.cert.is_empty() {
                relay.listen.config.tls.cert = vec![cert];
            }
        }
        if let Some(key) = file.peer_key.clone() {
            relay.cluster.listen.key = vec![key.clone()];
            relay.connect.tls.key = Some(key.clone());
            if relay.listen.config.tls.key.is_empty() {
                relay.listen.config.tls.key = vec![key];
            }
        }
        if !file.mesh_ca.is_empty() {
            relay.cluster.listen.root = file.mesh_ca.clone();
            relay.connect.tls.root = file.mesh_ca;
            relay.connect.tls.system_roots = Some(true);
        }
        relay.listen.config.tls.root.clear();
        relay.auth = moq_relay::auth::Config::default();
        relay.cluster.connect.clear();
        relay.cluster.token = None;
        relay.kixel.enabled = Some(kixel);

        for input in file.upstream {
            let endpoint = input.into_endpoint();
            ensure!(!endpoint.url.is_empty(), "upstream URL cannot be empty");
            let root_from_token = endpoint_root_from_token(&endpoint, auth_key.as_ref());
            let mut peer = moq_relay::cluster::Peer::new(endpoint.url.clone())
                .with_upstream(true)
                .with_cost(endpoint.cost.unwrap_or(UPSTREAM_COST));
            if let Some(root) = endpoint.root.clone().or(root_from_token) {
                peer = peer.with_root(root);
            }
            if let Some(path) = endpoint.token_file.as_ref().or(file.token_file.as_ref()) {
                peer = peer.with_token(read_token(path)?);
            }
            if kixel {
                peer = peer
                    .with_dial(moq_net::Prefixes::new())
                    .with_accept(moq_net::Prefixes::new());
            }
            relay.cluster.connect.push(peer);
        }

        let mut admission_peers = Vec::new();
        for input in file.peer {
            let endpoint = input.into_endpoint();
            ensure!(!endpoint.url.is_empty(), "peer URL cannot be empty");
            ensure!(
                endpoint.token_file.is_none(),
                "local peers use [connect.tls] mTLS and cannot use a JWT token"
            );
            let id = endpoint.id.clone().unwrap_or_else(|| endpoint.url.clone());
            let publish = prefixes_or_all(&endpoint.publish)?;
            let subscribe = prefixes_or_all(&endpoint.subscribe)?;
            let dial = prefixes_or_empty(&endpoint.dial)?;
            let accept = prefixes_or_empty(&endpoint.accept)?;
            let mut peer = moq_relay::cluster::Peer::new(endpoint.url)
                .with_cost(endpoint.cost.unwrap_or(LOCAL_COST));
            if let Some(root) = endpoint.root.clone() {
                peer = peer.with_root(root);
            }
            if kixel {
                peer = peer.with_dial(dial.clone()).with_accept(accept.clone());
            }
            relay.cluster.connect.push(peer);
            admission_peers.push(PeerAdmission {
                id,
                root: endpoint.root,
                cert_hashes: endpoint
                    .cert_hashes
                    .into_iter()
                    .map(|hash| normalize_hash(hash.as_str()))
                    .collect(),
                publish,
                subscribe,
                dial,
                accept,
            });
        }
        let revoked_certs = file
            .revoked_certs
            .into_iter()
            .map(|hash| normalize_hash(&hash))
            .collect();
        Ok(NodeConfig {
            relay,
            policy: Policy {
                auth_key,
                peers: admission_peers,
                revoked_certs,
                kixel,
                active: Arc::new(Mutex::new(HashMap::new())),
            },
        })
    }
}

struct NodeConfig {
    relay: moq_relay::Config,
    policy: Policy,
}
impl Endpoint {
    fn from_url(url: String) -> Self {
        Self {
            url,
            ..Default::default()
        }
    }
}
impl EndpointInput {
    fn into_endpoint(self) -> Endpoint {
        match self {
            Self::Url(url) => Endpoint::from_url(url),
            Self::Object(endpoint) => *endpoint,
        }
    }
}

fn load_file(path: &Path) -> Result<(moq_relay::Config, FileSettings)> {
    let body = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let settings: FileSettings =
        toml::from_str(&body).with_context(|| format!("failed to parse {}", path.display()))?;
    let mut value: toml::Value =
        toml::from_str(&body).with_context(|| format!("failed to parse {}", path.display()))?;
    if let Some(table) = value.as_table_mut() {
        for key in [
            "auth_key",
            "mesh_ca",
            "peer_cert",
            "peer_key",
            "token_file",
            "upstream",
            "peer",
            "revoked_certs",
            "kixel",
            "cluster_listen",
        ] {
            table.remove(key);
        }
    }
    Ok((
        toml::Value::try_into(value).context("invalid relay configuration")?,
        settings,
    ))
}
fn parse_bind(value: &str) -> Result<moq_tokio::listen::Bind> {
    value
        .parse()
        .map_err(|err| anyhow::anyhow!("invalid listen address {value:?}: {err}"))
}
fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("invalid boolean {value:?}")),
    }
}
fn read_token(path: &Path) -> Result<String> {
    let token = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read token file {}", path.display()))?;
    ensure!(
        !token.trim().is_empty(),
        "token file {} is empty",
        path.display()
    );
    Ok(token.trim().to_owned())
}
fn endpoint_root_from_token(
    endpoint: &Endpoint,
    key: Option<&moq_auth::VerifyingKey>,
) -> Option<String> {
    let key = key?;
    let token = read_token(endpoint.token_file.as_ref()?).ok()?;
    key.verify(&token).ok().map(|claims| claims.root)
}
fn normalize_hash(hash: &str) -> String {
    hash.trim().to_ascii_lowercase().replace(':', "")
}
fn prefixes_or_all(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    if input.is_empty() {
        Ok(moq_net::Prefixes::all())
    } else {
        parse_prefixes(input.values())
    }
}
fn prefixes_or_empty(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    if input.is_empty() {
        Ok(moq_net::Prefixes::new())
    } else {
        parse_prefixes(input.values())
    }
}
fn parse_prefixes(values: &[String]) -> Result<moq_net::Prefixes> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<moq_auth::Prefix>()
                .map_err(|err| anyhow::anyhow!("invalid prefix {value:?}: {err}"))
        })
        .collect()
}

async fn admit_loop(mut admissions: moq_relay::auth::Admissions, policy: Policy) {
    while let Some(admission) = admissions.next().await {
        match policy.admit(&admission.request) {
            Ok((grant, producer)) => {
                let consumer = if let Some((id, producer, consumer)) = producer {
                    policy
                        .active
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(id, producer);
                    consumer
                } else {
                    moq_auth::lease::Consumer::fixed(grant)
                };
                admission.grant(consumer);
            }
            Err(error) => admission.refuse(error),
        }
    }
}

impl Policy {
    fn admit(&self, request: &moq_auth::Request) -> AdmissionResult {
        if let Some(tls) = &request.tls {
            let chain = if tls.chain.is_empty() {
                std::slice::from_ref(&tls.fingerprint)
            } else {
                tls.chain.as_slice()
            };
            if chain
                .iter()
                .any(|hash| self.revoked_certs.contains(&normalize_hash(hash)))
            {
                return Err(refused("peer certificate is revoked"));
            }
            let Some(peer) = self
                .peers
                .iter()
                .find(|peer| peer.cert_hashes.contains(&normalize_hash(&tls.fingerprint)))
            else {
                return Err(refused("peer certificate is not configured"));
            };
            let mut grant = moq_auth::Grant::new(peer.publish.clone(), peer.subscribe.clone());
            grant.root = peer.root.clone();
            grant.link = Some(moq_auth::Link::Peer);
            if self.kixel {
                grant.dial = peer.dial.clone();
                grant.accept = peer.accept.clone();
            }
            grant.expires = tls.expires;
            let (producer, consumer) = moq_auth::lease::Producer::new(grant.clone());
            return Ok((grant, Some((peer.id.clone(), producer, consumer))));
        }
        let Some(key) = &self.auth_key else {
            return Err(refused("client JWT authentication is not configured"));
        };
        let Some(token) = request.token.as_ref() else {
            return Err(refused("client JWT is required"));
        };
        let token =
            std::str::from_utf8(&token.value).map_err(|_| refused("client JWT is not UTF-8"))?;
        let claims = key
            .verify(token)
            .map_err(|_| refused("client JWT verification failed"))?;
        let permissions = claims
            .authorize(&request.path)
            .map_err(|_| refused("client JWT does not cover this path"))?;
        let mut grant = moq_auth::Grant::new(permissions.publish, permissions.subscribe);
        grant.push = permissions.push;
        grant.listen = permissions.listen;
        grant.expires = claims.expires;
        Ok((grant, None))
    }
}
fn refused(message: &str) -> moq_relay::auth::Error {
    tracing::warn!(%message, "admission refused");
    moq_relay::auth::Error::Refused(Default::default())
}
fn help() -> String {
    format!(
        "kixel {VERSION}\n\nUsage: kixel [OPTIONS]\n\nOptions:\n  --listen ADDR              Public MoQ client QUIC listener\n  --cluster-listen ADDR      mTLS-only peer QUIC listener\n  --config FILE              TOML configuration file\n  --upstream URL             Static upstream relay (repeatable)\n  --peer URL                 Static mTLS peer (repeatable)\n  --auth-key FILE            JWT verification JWK\n  --mesh-ca FILE             Mesh CA PEM (repeatable)\n  --peer-cert FILE           Mesh leaf certificate PEM\n  --peer-key FILE            Mesh leaf private key PEM\n  --token-file FILE          JWT file for upstream links\n  --kixel[=BOOL]             Enable kixel-00-wip tunnels\n  --revoked-cert HASH        Revoke a certificate chain hash\n  -h, --help                 Print this help\n  -V, --version              Print version"
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    moq_tokio::crypto::install_default();
    let cli = match Cli::parse(std::env::args_os().skip(1)) {
        Ok(cli) => cli,
        Err(answer) if answer.starts_with("kixel ") => {
            println!("{answer}");
            return Ok(());
        }
        Err(error) => bail!(error),
    };
    let NodeConfig { relay, policy } = cli.resolve()?;
    let mut relay = moq_relay::Relay::load(relay).await?;
    let admissions = relay
        .admissions()
        .context("kixel relay did not expose embedded admissions")?;
    tokio::spawn(admit_loop(admissions, policy));
    relay.run().await
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn raw_tokens_are_not_a_cli_option() {
        let error = Cli::parse([OsString::from("--token"), OsString::from("jwt")]).unwrap_err();
        assert!(error.contains("unrecognized argument"));
    }
    #[test]
    fn peer_defaults_are_scoped() {
        let peer = Endpoint::from_url("moqt://127.0.0.1:443".into());
        assert!(peer.dial.is_empty());
        assert!(peer.accept.is_empty());
    }
    #[test]
    fn hashes_are_compared_canonically() {
        assert_eq!(normalize_hash("AA:bb"), "aabb");
    }
}
