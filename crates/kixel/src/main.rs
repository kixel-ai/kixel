//! The `kixel` node, a small policy wrapper around `moq-relay`.

use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use moq_net::transport::poll::{RecvStream as _, SendStream as _};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LOCAL_COST: u64 = 1;
const UPSTREAM_COST: u64 = 2;
const PROXY_MAX_CONNECTIONS: usize = 128;
const PROXY_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
struct ExposeMapping {
    path: String,
    target: String,
}

#[derive(Clone, Debug)]
struct DialMapping {
    path: String,
    bind: String,
}

#[derive(Clone, Debug, Default)]
struct ProxyConfig {
    expose: Vec<ExposeMapping>,
    dial: Vec<DialMapping>,
    allow_non_loopback: bool,
}

#[derive(Clone, Debug, Default)]
struct Cli {
    config: Option<PathBuf>,
    listen: Option<String>,
    listen_cert: Option<PathBuf>,
    listen_key: Option<PathBuf>,
    cluster_listen: Option<String>,
    auth_key: Option<PathBuf>,
    mesh_ca: Vec<PathBuf>,
    peer_cert: Option<PathBuf>,
    peer_key: Option<PathBuf>,
    token_file: Option<PathBuf>,
    kixel: Option<bool>,
    kixel_client_pushes: Option<usize>,
    kixel_client_push_groups: Option<usize>,
    kixel_client_push_buffer: Option<String>,
    kixel_peer_pushes: Option<usize>,
    kixel_peer_push_groups: Option<usize>,
    kixel_peer_push_buffer: Option<String>,
    upstreams: Vec<Endpoint>,
    peers: Vec<Endpoint>,
    revoked_certs: BTreeSet<String>,
    expose: Vec<ExposeMapping>,
    dial: Vec<DialMapping>,
    allow_non_loopback: bool,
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
    /// Prefixes where this outbound peer may push tracks into this node.
    /// An omitted value is intentionally empty. Push is a separate capability
    /// from publishing a broadcast and must never be inherited implicitly.
    push: PrefixInput,
    /// Prefixes where this outbound peer may listen for tracks pushed into this
    /// node. An omitted value is intentionally empty.
    listen: PrefixInput,
    dial: PrefixInput,
    accept: PrefixInput,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum CertificateHash {
    Text(String),
    Object {
        hash: String,
        #[serde(default)]
        #[expect(
            dead_code,
            reason = "certificate expiry is managed by the control client"
        )]
        expires: Option<serde::de::IgnoredAny>,
    },
}
impl CertificateHash {
    fn as_str(&self) -> &str {
        match self {
            Self::Text(value) | Self::Object { hash: value, .. } => value,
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
    cluster_listen: Option<String>,
    expose: Vec<ExposeMappingFile>,
    dial: Vec<DialMappingFile>,
    allow_non_loopback: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposeMappingFile {
    path: String,
    #[serde(alias = "host")]
    target: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DialMappingFile {
    path: String,
    bind: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum KixelSetting {
    Bool(bool),
    Table { enabled: Option<bool> },
}

impl KixelSetting {
    fn enabled(&self) -> Option<bool> {
        match self {
            Self::Bool(enabled) => Some(*enabled),
            Self::Table { enabled } => *enabled,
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
    push: moq_net::Prefixes,
    listen: moq_net::Prefixes,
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
        let mut cli = Self {
            token_file: std::env::var_os("KIXEL_TOKEN_FILE").map(PathBuf::from),
            ..Default::default()
        };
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
                "expose" => {
                    let path = args
                        .next()
                        .map(|value| value.to_string_lossy().into_owned())
                        .ok_or_else(|| "expose needs a path".to_owned())?;
                    let target = args
                        .next()
                        .map(|value| value.to_string_lossy().into_owned())
                        .ok_or_else(|| "expose needs a host:port".to_owned())?;
                    cli.expose.push(ExposeMapping { path, target });
                }
                "dial" => {
                    let path = args
                        .next()
                        .map(|value| value.to_string_lossy().into_owned())
                        .ok_or_else(|| "dial needs a path".to_owned())?;
                    let bind_flag = args
                        .next()
                        .map(|value| value.to_string_lossy().into_owned())
                        .ok_or_else(|| "dial needs --bind BIND_ADDR".to_owned())?;
                    let bind_name = bind_flag
                        .split_once('=')
                        .map_or(bind_flag.as_str(), |(name, _)| name);
                    if bind_name != "--bind" {
                        return Err("dial needs --bind BIND_ADDR".into());
                    }
                    let bind = bind_flag
                        .split_once('=')
                        .map(|(_, value)| value.to_owned())
                        .or_else(|| {
                            args.next()
                                .map(|value| value.to_string_lossy().into_owned())
                        })
                        .ok_or_else(|| "--bind needs an address".to_owned())?;
                    cli.dial.push(DialMapping { path, bind });
                }
                "-h" | "--help" => return Err(help()),
                "-V" | "--version" => return Err(format!("kixel {VERSION}")),
                "--config" | "--file" => cli.config = Some(PathBuf::from(value(&mut args)?)),
                "--listen" => cli.listen = Some(value(&mut args)?),
                "--listen-cert" => cli.listen_cert = Some(PathBuf::from(value(&mut args)?)),
                "--listen-key" => cli.listen_key = Some(PathBuf::from(value(&mut args)?)),
                "--cluster-listen" => cli.cluster_listen = Some(value(&mut args)?),
                "--auth-key" => cli.auth_key = Some(PathBuf::from(value(&mut args)?)),
                "--mesh-ca" => cli.mesh_ca.push(PathBuf::from(value(&mut args)?)),
                "--peer-cert" => cli.peer_cert = Some(PathBuf::from(value(&mut args)?)),
                "--peer-key" => cli.peer_key = Some(PathBuf::from(value(&mut args)?)),
                "--token-file" => cli.token_file = Some(PathBuf::from(value(&mut args)?)),
                "--upstream" => cli.upstreams.push(Endpoint::from_url(value(&mut args)?)),
                "--peer" => cli.peers.push(Endpoint::from_cli_peer(value(&mut args)?)?),
                "--revoked-cert" => {
                    cli.revoked_certs.insert(value(&mut args)?);
                }
                "--allow-non-loopback" => {
                    cli.allow_non_loopback = match inline {
                        Some(value) => parse_bool(value)?,
                        None => true,
                    };
                }
                "--expose" => {
                    let mapping = value(&mut args)?;
                    let (path, target) = mapping
                        .split_once('=')
                        .filter(|(path, target)| !path.is_empty() && !target.is_empty())
                        .ok_or_else(|| "--expose needs PATH=HOST:PORT".to_owned())?;
                    cli.expose.push(ExposeMapping {
                        path: path.to_owned(),
                        target: target.to_owned(),
                    });
                }
                "--dial" => {
                    let mapping = value(&mut args)?;
                    let (bind, path) = mapping
                        .split_once('=')
                        .filter(|(bind, path)| !bind.is_empty() && !path.is_empty())
                        .ok_or_else(|| "--dial needs BIND_ADDR=PATH".to_owned())?;
                    cli.dial.push(DialMapping {
                        path: path.to_owned(),
                        bind: bind.to_owned(),
                    });
                }
                "--kixel" => {
                    cli.kixel = Some(match inline {
                        Some(value) => parse_bool(value)?,
                        None => true,
                    });
                }
                "--kixel-client-pushes" => {
                    cli.kixel_client_pushes = Some(parse_usize(&value(&mut args)?, name)?);
                }
                "--kixel-client-push-groups" => {
                    cli.kixel_client_push_groups = Some(parse_usize(&value(&mut args)?, name)?);
                }
                "--kixel-client-push-buffer" => {
                    cli.kixel_client_push_buffer = Some(value(&mut args)?);
                }
                "--kixel-peer-pushes" => {
                    cli.kixel_peer_pushes = Some(parse_usize(&value(&mut args)?, name)?);
                }
                "--kixel-peer-push-groups" => {
                    cli.kixel_peer_push_groups = Some(parse_usize(&value(&mut args)?, name)?);
                }
                "--kixel-peer-push-buffer" => {
                    cli.kixel_peer_push_buffer = Some(value(&mut args)?);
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
        if let Some(value) = file.cluster_listen.take() {
            relay.cluster.listen.bind = Some(parse_bind(&value)?);
        }
        if let Some(value) = self.listen {
            relay.listen.config.bind = Some(parse_bind(&value)?);
        }
        if let Some(value) = self.cluster_listen {
            relay.cluster.listen.bind = Some(parse_bind(&value)?);
        }
        if let Some(cert) = self.listen_cert {
            relay.listen.config.tls.cert = vec![cert];
        }
        if let Some(key) = self.listen_key {
            relay.listen.config.tls.key = vec![key];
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
        if let Some(pushes) = self.kixel_client_pushes {
            relay.kixel.client.pushes = pushes;
        }
        if let Some(push_groups) = self.kixel_client_push_groups {
            relay.kixel.client.push_groups = push_groups;
        }
        if let Some(push_buffer) = self.kixel_client_push_buffer {
            relay.kixel.client.push_buffer = push_buffer
                .parse()
                .context("invalid --kixel-client-push-buffer")?;
        }
        if let Some(pushes) = self.kixel_peer_pushes {
            relay.kixel.peer.pushes = pushes;
        }
        if let Some(push_groups) = self.kixel_peer_push_groups {
            relay.kixel.peer.push_groups = push_groups;
        }
        if let Some(push_buffer) = self.kixel_peer_push_buffer {
            relay.kixel.peer.push_buffer = push_buffer
                .parse()
                .context("invalid --kixel-peer-push-buffer")?;
        }
        file.allow_non_loopback |= self.allow_non_loopback;
        file.expose
            .extend(self.expose.into_iter().map(|mapping| ExposeMappingFile {
                path: mapping.path,
                target: mapping.target,
            }));
        file.dial
            .extend(self.dial.into_iter().map(|mapping| DialMappingFile {
                path: mapping.path,
                bind: mapping.bind,
            }));
        if !self.upstreams.is_empty() {
            file.upstream.extend(
                self.upstreams
                    .into_iter()
                    .map(|endpoint| EndpointInput::Object(Box::new(endpoint))),
            );
        }
        if !self.peers.is_empty() {
            file.peer.extend(
                self.peers
                    .into_iter()
                    .map(|endpoint| EndpointInput::Object(Box::new(endpoint))),
            );
        }
        file.revoked_certs.extend(self.revoked_certs);
        let revoked_certs: BTreeSet<String> = file
            .revoked_certs
            .iter()
            .map(|hash| normalize_hash(hash))
            .collect::<Result<_>>()?;

        let auth_key = file
            .auth_key
            .as_ref()
            .map(moq_auth::VerifyingKey::from_file)
            .transpose()
            .context("failed to load --auth-key")?;
        // Push/listen links are part of kixel's node-wide transport. Enabling
        // either direction on a configured endpoint must therefore turn the
        // transport on even when the operator omitted the legacy bool switch.
        let endpoint_push_routing = file
            .upstream
            .iter()
            .chain(file.peer.iter())
            .any(EndpointInput::has_push_routing);
        let proxy_routing = !file.expose.is_empty() || !file.dial.is_empty();
        let kixel = match file.kixel.as_ref().and_then(KixelSetting::enabled) {
            Some(enabled) => {
                ensure!(
                    enabled || (!endpoint_push_routing && !proxy_routing),
                    "kixel.enabled=true is required when push/listen routing or TCP proxies are configured"
                );
                enabled
            }
            None => endpoint_push_routing || proxy_routing,
        };
        let proxy = ProxyConfig {
            expose: file
                .expose
                .iter()
                .map(|mapping| ExposeMapping {
                    path: mapping.path.clone(),
                    target: mapping.target.clone(),
                })
                .collect(),
            dial: file
                .dial
                .iter()
                .map(|mapping| DialMapping {
                    path: mapping.path.clone(),
                    bind: mapping.bind.clone(),
                })
                .collect(),
            allow_non_loopback: file.allow_non_loopback,
        };
        for mapping in &proxy.expose {
            ensure!(!mapping.path.is_empty(), "proxy path cannot be empty");
            ensure!(!mapping.target.is_empty(), "expose target cannot be empty");
            moq_net::Path::new(&mapping.path)
                .with_context(|| format!("invalid proxy path {:?}", mapping.path))?;
        }
        for mapping in &proxy.dial {
            ensure!(!mapping.path.is_empty(), "proxy path cannot be empty");
            moq_net::Path::new(&mapping.path)
                .with_context(|| format!("invalid proxy path {:?}", mapping.path))?;
            let bind: std::net::SocketAddr = mapping
                .bind
                .parse()
                .with_context(|| format!("invalid dial bind address {:?}", mapping.bind))?;
            ensure!(
                proxy.allow_non_loopback || bind.ip().is_loopback(),
                "dial bind address {} is not loopback; pass --allow-non-loopback or set allow_non_loopback = true",
                bind
            );
        }
        if let Some(cert) = file.peer_cert.clone() {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.cert = vec![cert.clone()];
            }
            relay.connect.tls.cert = Some(cert.clone());
        }
        if let Some(key) = file.peer_key.clone() {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.key = vec![key.clone()];
            }
            relay.connect.tls.key = Some(key.clone());
        }
        if !file.mesh_ca.is_empty() {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.root = file.mesh_ca.clone();
            }
            relay.connect.tls.root = file.mesh_ca;
            relay.connect.tls.system_roots = Some(true);
        }
        // The public listener is JWT-only. Keep the mesh CA on the dedicated
        // cluster listener and never ask local clients for certificates.
        relay.listen.config.tls.root.clear();
        relay.auth = moq_relay::auth::Config::default();
        relay.cluster.connect.clear();
        relay.cluster.token = None;
        relay.kixel.enabled = Some(kixel);
        ensure!(
            (!relay.listen.config.tls.cert.is_empty() && !relay.listen.config.tls.key.is_empty())
                || !relay.listen.config.tls.generate.is_empty(),
            "public listener needs [listen.tls] cert/key, [listen.tls] generate, or --listen-cert and --listen-key"
        );
        if !file.peer.is_empty() {
            ensure!(
                !relay.connect.tls.root.is_empty()
                    && relay.connect.tls.cert.is_some()
                    && relay.connect.tls.key.is_some(),
                "local peers need --mesh-ca, --peer-cert, and --peer-key for [connect.tls] mTLS"
            );
        }
        ensure!(
            relay.cluster.listen.bind.is_none()
                || (!relay.cluster.listen.root.is_empty()
                    && !relay.cluster.listen.cert.is_empty()
                    && !relay.cluster.listen.key.is_empty()),
            "--cluster-listen needs --mesh-ca, --peer-cert, and --peer-key"
        );

        for input in file.upstream {
            let endpoint = input.into_endpoint();
            ensure!(!endpoint.url.is_empty(), "upstream URL cannot be empty");
            ensure_secure_url(&endpoint.url)?;
            let token_path = endpoint.token_file.as_ref().or(file.token_file.as_ref());
            let token = token_path.map(|path| read_token(path)).transpose()?;
            ensure!(
                token.is_some(),
                "upstream {} needs token_file or KIXEL_TOKEN_FILE",
                endpoint.url
            );
            let root_from_token = token.as_deref().map(token_root).transpose()?;
            let url_root = url::Url::parse(&endpoint.url)
                .with_context(|| format!("invalid upstream URL {:?}", endpoint.url))?
                .path()
                .trim_matches('/')
                .to_owned();
            if let Some(token_root) = root_from_token.as_deref().filter(|root| !root.is_empty())
                && !url_root.is_empty()
            {
                let token_root = token_root
                    .parse::<moq_auth::Prefix>()
                    .with_context(|| format!("invalid token root {token_root:?}"))?;
                ensure!(
                    token_root.overlaps(&url_root),
                    "upstream token root {token_root} does not overlap URL root {url_root:?}"
                );
            }
            let local_root = endpoint.root.clone().unwrap_or(url_root);
            let mut peer = moq_relay::cluster::Peer::new(endpoint.url.clone())
                .with_upstream(true)
                .with_cost(endpoint.cost.unwrap_or(UPSTREAM_COST));
            if !local_root.is_empty() {
                peer = peer.with_root(local_root);
            }
            if let Some(token) = token {
                peer = peer.with_token(token);
            }
            if kixel {
                peer = peer
                    .with_dial(prefixes_or_empty(&endpoint.dial)?)
                    .with_accept(prefixes_or_empty(&endpoint.accept)?)
                    // Push/listen are independent from broadcast import/export.
                    // Always send explicit empty scopes so omitted settings
                    // grant no push capability on an outbound link.
                    .with_push(prefixes_or_empty(&endpoint.push)?)
                    .with_listen(prefixes_or_empty(&endpoint.listen)?);
            }
            peer = peer
                .with_import(prefixes_or_all(&endpoint.publish)?)
                .with_export(prefixes_or_all(&endpoint.subscribe)?);
            relay.cluster.connect.push(peer);
        }

        let mut admission_peers = Vec::new();
        for input in file.peer {
            let endpoint = input.into_endpoint();
            ensure!(!endpoint.url.is_empty(), "peer URL cannot be empty");
            ensure_secure_url(&endpoint.url)?;
            ensure!(
                endpoint.token_file.is_none(),
                "local peers use [connect.tls] mTLS and cannot use a JWT token"
            );
            let id = endpoint.id.clone().unwrap_or_else(|| endpoint.url.clone());
            let publish = prefixes_or_all(&endpoint.publish)?;
            let subscribe = prefixes_or_all(&endpoint.subscribe)?;
            let push = prefixes_or_empty(&endpoint.push)?;
            let listen = prefixes_or_empty(&endpoint.listen)?;
            let dial = prefixes_or_empty(&endpoint.dial)?;
            let accept = prefixes_or_empty(&endpoint.accept)?;
            let cert_hashes: BTreeSet<String> = endpoint
                .cert_hashes
                .iter()
                .map(|hash| normalize_hash(hash.as_str()))
                .collect::<Result<_>>()?;
            let mut peer = moq_relay::cluster::Peer::new(endpoint.url)
                .with_cost(endpoint.cost.unwrap_or(LOCAL_COST));
            if let Some(root) = endpoint.root.clone() {
                peer = peer.with_root(root);
            }
            if kixel {
                peer = peer
                    .with_dial(dial.clone())
                    .with_accept(accept.clone())
                    // Keep omitted outbound push/listen scopes explicit when
                    // kixel is enabled. Disabled nodes must omit these fields
                    // because moq-relay rejects any kixel peer scope without
                    // its transport enabled.
                    .with_push(push.clone())
                    .with_listen(listen.clone());
            }
            peer = peer
                .with_import(publish.clone())
                .with_export(subscribe.clone());
            if cert_hashes.is_empty()
                || !cert_hashes.iter().all(|hash| revoked_certs.contains(hash))
            {
                relay.cluster.connect.push(peer);
            }
            admission_peers.push(PeerAdmission {
                id,
                root: endpoint.root,
                cert_hashes: endpoint
                    .cert_hashes
                    .into_iter()
                    .map(|hash| normalize_hash(hash.as_str()))
                    .collect::<Result<_>>()?,
                publish,
                subscribe,
                push,
                listen,
                dial,
                accept,
            });
        }
        Ok(NodeConfig {
            relay,
            policy: Policy {
                auth_key,
                peers: admission_peers,
                revoked_certs,
                kixel,
                active: Arc::new(Mutex::new(HashMap::new())),
            },
            proxy,
        })
    }
}

struct NodeConfig {
    relay: moq_relay::Config,
    policy: Policy,
    proxy: ProxyConfig,
}

async fn proxy_tcp_to_tunnel(
    mut tcp: tokio::net::tcp::ReadHalf<'_>,
    mut tunnel: kixel_net::stream::SendStream,
) -> Result<()> {
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        let size = tcp
            .read(&mut buffer)
            .await
            .context("read TCP proxy input")?;
        if size == 0 {
            tunnel.finish().map_err(|error| anyhow::anyhow!(error))?;
            return Ok(());
        }
        let mut offset = 0;
        while offset < size {
            let written = tunnel
                .write(&buffer[offset..size])
                .await
                .map_err(|error| anyhow::anyhow!(error))?;
            offset += written;
        }
    }
}

async fn proxy_tunnel_to_tcp(
    mut tunnel: kixel_net::stream::RecvStream,
    mut tcp: tokio::net::tcp::WriteHalf<'_>,
) -> Result<()> {
    while let Some(bytes) = tunnel
        .read_chunk(16 * 1024)
        .await
        .map_err(|error| anyhow::anyhow!(error))?
    {
        tcp.write_all(&bytes)
            .await
            .context("write TCP proxy output")?;
    }
    tcp.shutdown()
        .await
        .context("half-close TCP proxy output")?;
    Ok(())
}

async fn bridge_tcp_tunnel(
    mut tcp: tokio::net::TcpStream,
    send: kixel_net::stream::SendStream,
    recv: kixel_net::stream::RecvStream,
) {
    let (read, write) = tcp.split();
    let result = tokio::try_join!(
        proxy_tcp_to_tunnel(read, send),
        proxy_tunnel_to_tcp(recv, write),
    );
    if let Err(error) = result {
        tracing::debug!(%error, "TCP proxy stopped");
        let _ = tcp.set_zero_linger();
    }
}

struct ExposeRuntime {
    acceptor: kixel_net::stream::Acceptor,
    target: String,
    permits: Arc<tokio::sync::Semaphore>,
}

fn prepare_expose(
    mapping: ExposeMapping,
    tunnels: moq_relay::kixel::Tunnels,
) -> Result<ExposeRuntime> {
    ensure!(!mapping.target.is_empty(), "expose target cannot be empty");
    let path = moq_net::Path::new(&mapping.path).context("invalid expose path")?;
    let acceptor = tunnels
        .accept(kixel_net::stream::Claim::new(path))
        .context("claim exposed TCP path")?;
    Ok(ExposeRuntime {
        acceptor,
        target: mapping.target,
        permits: Arc::new(tokio::sync::Semaphore::new(PROXY_MAX_CONNECTIONS)),
    })
}

async fn run_expose(runtime: ExposeRuntime) {
    let ExposeRuntime {
        acceptor,
        target,
        permits,
    } = runtime;
    loop {
        let incoming = acceptor.accept().await;
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                incoming.refuse(kixel_net::stream::RefuseCode::NO_CAPACITY);
                continue;
            }
        };
        let target = target.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (send, recv) = incoming.accept();
            let tcp = match tokio::time::timeout(
                PROXY_DIAL_TIMEOUT,
                tokio::net::TcpStream::connect(&target),
            )
            .await
            {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(error)) => {
                    tracing::warn!(%error, %target, "exposed TCP target refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!(%target, "exposed TCP target dial timed out");
                    return;
                }
            };
            bridge_tcp_tunnel(tcp, send, recv).await;
        });
    }
}

struct DialRuntime {
    listener: tokio::net::TcpListener,
    path: moq_net::Path,
    permits: Arc<tokio::sync::Semaphore>,
}

async fn prepare_dial(mapping: DialMapping) -> Result<DialRuntime> {
    let bind: std::net::SocketAddr = mapping
        .bind
        .parse()
        .with_context(|| format!("invalid dial bind address {:?}", mapping.bind))?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind dial listener {bind}"))?;
    let path = moq_net::Path::new(&mapping.path).context("invalid dial path")?;
    Ok(DialRuntime {
        listener,
        path,
        permits: Arc::new(tokio::sync::Semaphore::new(PROXY_MAX_CONNECTIONS)),
    })
}

async fn run_dial(runtime: DialRuntime, tunnels: moq_relay::kixel::Tunnels) -> Result<()> {
    let DialRuntime {
        listener,
        path,
        permits,
    } = runtime;
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::Interrupted
                ) =>
            {
                tracing::warn!(%error, "transient local dial accept error");
                continue;
            }
            Err(error) if matches!(error.raw_os_error(), Some(23 | 24)) => {
                tracing::warn!(%error, "local dial accept hit file descriptor limit");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(error) => return Err(error).context("accept local dial"),
        };
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!("local dial connection limit reached");
                drop(tcp);
                continue;
            }
        };
        let tunnels = tunnels.clone();
        let path = path.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let dial = kixel_net::stream::Dial::new(path);
            let dialed =
                match tokio::time::timeout(PROXY_DIAL_TIMEOUT, tunnels.dial(dial, None)).await {
                    Ok(Ok(dialed)) => dialed,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "TCP tunnel was refused");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!("TCP tunnel dial timed out");
                        return;
                    }
                };
            let mut answer = dialed.answer;
            let recv = match tokio::time::timeout(PROXY_DIAL_TIMEOUT, answer.accepted()).await {
                Ok(Ok(recv)) => recv,
                Ok(Err(error)) => {
                    tracing::warn!(%error, "TCP tunnel answer was refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!("TCP tunnel answer timed out");
                    return;
                }
            };
            bridge_tcp_tunnel(tcp, dialed.send, recv).await;
        });
    }
}

async fn spawn_proxies(proxy: &ProxyConfig, relay: &moq_relay::Relay) -> Result<()> {
    if proxy.expose.is_empty() && proxy.dial.is_empty() {
        return Ok(());
    }
    let tunnels = relay
        .cluster()
        .kixel()
        .context("kixel tunnels are not enabled")?
        .tunnels();
    for mapping in proxy.expose.clone() {
        let runtime = prepare_expose(mapping, tunnels.clone())?;
        tokio::spawn(async move { run_expose(runtime).await });
    }
    for mapping in proxy.dial.clone() {
        let runtime = prepare_dial(mapping).await?;
        let tunnels = tunnels.clone();
        tokio::spawn(async move {
            if let Err(error) = run_dial(runtime, tunnels).await {
                tracing::error!(%error, "TCP dial listener stopped");
            }
        });
    }
    Ok(())
}
impl Endpoint {
    fn from_url(url: String) -> Self {
        Self {
            url,
            ..Default::default()
        }
    }

    fn from_cli_peer(value: String) -> Result<Self, String> {
        let mut parts = value.split(',');
        let url = parts.next().unwrap_or_default().to_owned();
        if url.is_empty() {
            return Err("--peer needs a URL".into());
        }
        let mut endpoint = Self::from_url(url);
        for part in parts {
            let Some(hash) = part.strip_prefix("cert=").filter(|hash| !hash.is_empty()) else {
                return Err("--peer metadata must use cert=HASH".into());
            };
            endpoint
                .cert_hashes
                .push(CertificateHash::Text(hash.into()));
        }
        Ok(endpoint)
    }
}
impl EndpointInput {
    fn into_endpoint(self) -> Endpoint {
        match self {
            Self::Url(url) => Endpoint::from_url(url),
            Self::Object(endpoint) => *endpoint,
        }
    }

    fn has_push_routing(&self) -> bool {
        match self {
            Self::Url(_) => false,
            Self::Object(endpoint) => {
                !endpoint.push.values().is_empty() || !endpoint.listen.values().is_empty()
            }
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
            "cluster_listen",
            "expose",
            "dial",
            "allow_non_loopback",
        ] {
            table.remove(key);
        }
        if table.get("kixel").is_some_and(|value| !value.is_table()) {
            table.remove("kixel");
        }
        ensure!(
            !table.contains_key("auth"),
            "auth configuration is controlled by kixel and cannot be set"
        );
        if let Some(cluster) = table.get("cluster").and_then(toml::Value::as_table) {
            for key in ["connect", "token", "api", "lan"] {
                ensure!(
                    !cluster.contains_key(key),
                    "cluster.{key} is not supported by kixel"
                );
            }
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
fn parse_usize(value: &str, name: &str) -> Result<usize, String> {
    value
        .parse()
        .map_err(|error| format!("{name} needs a non-negative integer: {error}"))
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
fn token_root(token: &str) -> Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .context("upstream token has no JWT payload")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .context("upstream token payload is not base64url")?;
    let claims: moq_auth::Claims = serde_json::from_slice(&bytes)
        .context("upstream token payload is not a MoQ claims object")?;
    Ok(claims.root)
}
fn normalize_hash(hash: &str) -> Result<String> {
    let hash = hash.trim();
    let hash = hash
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
        .map_or(hash, |_| &hash[7..]);
    let value = hash.to_ascii_lowercase().replace(':', "");
    ensure!(
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "certificate hash must be 64 hexadecimal SHA-256 characters"
    );
    Ok(value)
}
fn prefixes_or_all(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    match input {
        PrefixInput::None => Ok(moq_net::Prefixes::all()),
        _ => parse_prefixes(input.values()),
    }
}
fn prefixes_or_empty(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    match input {
        PrefixInput::None => Ok(moq_net::Prefixes::new()),
        _ => parse_prefixes(input.values()),
    }
}
fn ensure_secure_url(value: &str) -> Result<()> {
    let url = url::Url::parse(value).with_context(|| format!("invalid peer URL {value:?}"))?;
    ensure!(
        matches!(url.scheme(), "https" | "moqt" | "moql" | "wss" | "tls"),
        "peer URL must use TLS (https, moqt, moql, wss, or tls)"
    );
    ensure!(
        !url.query_pairs().any(|(name, _)| name == "jwt"),
        "peer URL cannot carry a JWT; use token_file or KIXEL_TOKEN_FILE"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "peer URL cannot carry userinfo credentials"
    );
    Ok(())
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
            Err(error) => {
                tracing::debug!(?error, "kixel admission refused");
                admission.refuse(error)
            }
        }
    }
}

impl Policy {
    fn admit(&self, request: &moq_auth::Request) -> AdmissionResult {
        if let Some(tls) = &request.tls {
            if request
                .token
                .as_ref()
                .is_some_and(|token| !token.value.is_empty())
                || has_jwt_query(request.query.as_deref())
            {
                return Err(refused(
                    "peer certificate cannot be combined with a client JWT",
                ));
            }
            let leaf = normalize_hash(&tls.fingerprint)
                .map_err(|_| refused("peer certificate fingerprint is invalid"))?;
            let chain = if tls.chain.is_empty() {
                vec![leaf.clone()]
            } else {
                tls.chain
                    .iter()
                    .map(|hash| {
                        normalize_hash(hash)
                            .map_err(|_| refused("peer certificate chain contains an invalid hash"))
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?
            };
            if chain.first() != Some(&leaf) {
                return Err(refused(
                    "peer certificate chain does not start with its leaf",
                ));
            }
            if chain.iter().any(|hash| self.revoked_certs.contains(hash)) {
                return Err(refused("peer certificate is revoked"));
            }
            let Some(peer) = self
                .peers
                .iter()
                .find(|peer| peer.cert_hashes.contains(&leaf))
            else {
                return Err(refused("peer certificate is not configured"));
            };
            let mut grant = moq_auth::Grant::new(peer.publish.clone(), peer.subscribe.clone());
            grant.root = peer.root.clone();
            grant.link = Some(moq_auth::Link::Peer);
            if self.kixel {
                grant.dial = peer.dial.clone();
                grant.accept = peer.accept.clone();
                // mTLS peers receive only the directional scopes configured
                // for their certificate. Client JWTs are never consulted on
                // this branch, including during certificate revocation.
                grant.push = peer.push.clone();
                grant.listen = peer.listen.clone();
            }
            grant.expires = tls.expires.filter(|expires| {
                // AUTH_OK carries a millisecond duration that the peer adds to its
                // u64-nanosecond wall clock. Keep ordinary certificate expiries while
                // refusing an unrepresentable far-future certificate deadline.
                let wire_max =
                    std::time::SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::MAX - 1_000_000);
                std::time::SystemTime::from(*expires) <= wire_max
            });
            if request.event.auth().is_some() {
                return Ok((grant, None));
            }
            let (producer, consumer) = moq_auth::lease::Producer::new(grant.clone());
            return Ok((grant, Some((peer.id.clone(), producer, consumer))));
        }
        let Some(key) = &self.auth_key else {
            return Err(refused("client JWT authentication is not configured"));
        };
        let attached = request.event.auth().is_some();
        let query_token = if attached {
            Vec::new()
        } else {
            query_jwts(request.query.as_deref())
        };
        if query_token.len() > 1 {
            return Err(refused("client query carries multiple JWTs"));
        }
        let setup_token = if let Some(token) = request.token.as_ref() {
            if token.kind != moq_auth::Token::OUT_OF_BAND {
                return Err(refused("client credential is not a JWT"));
            }
            Some(
                std::str::from_utf8(&token.value)
                    .map_err(|_| refused("client JWT is not UTF-8"))?,
            )
        } else {
            None
        };
        if attached && setup_token.is_none() {
            return Err(refused("attached client JWT is required"));
        }
        if let (Some(setup), Some(query)) = (setup_token, query_token.first())
            && setup != query
        {
            return Err(refused("client JWT differs between setup and query"));
        }
        let token = setup_token
            .or_else(|| query_token.first().map(String::as_str))
            .context("client JWT is required")
            .map_err(|_| refused("client JWT is required"))?;
        let claims = key
            .verify(token)
            .map_err(|_| refused("client JWT verification failed"))?;
        let permissions = claims
            .authorize(&request.path)
            .map_err(|_| refused("client JWT does not cover this path"))?;
        let mut grant = moq_auth::Grant::new(permissions.publish, permissions.subscribe);
        grant.publish.rate = claims.publish.rate;
        grant.subscribe.rate = claims.subscribe.rate;
        grant.push = permissions.push;
        grant.listen = permissions.listen;
        grant.expires = claims.expires;
        Ok((grant, None))
    }
}
fn query_jwts(query: Option<&str>) -> Vec<String> {
    query
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .filter(|(name, value)| name == "jwt" && !value.is_empty())
                .map(|(_, value)| value.into_owned())
                .collect()
        })
        .unwrap_or_default()
}
fn has_jwt_query(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "jwt")
    })
}
fn refused(message: &str) -> moq_relay::auth::Error {
    tracing::warn!(%message, "admission refused");
    moq_relay::auth::Error::Refused(Default::default())
}
fn help() -> String {
    format!(
        "kixel {VERSION}\n\nUsage: kixel [OPTIONS]\n\nCommands:\n  expose PATH HOST:PORT     Expose a local TCP service\n  dial PATH --bind ADDR     Bind a local TCP listener\n\nOptions:\n  --expose PATH=HOST:PORT   Expose a local TCP service (repeatable)\n  --dial ADDR=PATH          Bind a local TCP listener (repeatable)\n  --allow-non-loopback      Allow dial listeners outside loopback\n  --listen ADDR              Public MoQ client QUIC listener\n  --listen-cert FILE         Public listener certificate PEM\n  --listen-key FILE          Public listener private key PEM\n  --cluster-listen ADDR      mTLS-only peer QUIC listener\n  --config FILE              TOML configuration file\n  --upstream URL             Static upstream relay (repeatable)\n  --peer URL[,cert=HASH]     Static mTLS peer and optional leaf pin (repeatable)\n  --auth-key FILE            JWT verification JWK\n  --mesh-ca FILE             Mesh CA PEM (repeatable)\n  --peer-cert FILE           Mesh leaf certificate PEM\n  --peer-key FILE            Mesh leaf private key PEM\n  --token-file FILE          JWT file for upstream links\n  --kixel[=BOOL]             Enable kixel-00-wip tunnels and push/listen routing\n  --kixel-client-pushes N    Maximum pushed tracks per client\n  --kixel-client-push-groups N\n                             Maximum queued pushed groups per client\n  --kixel-client-push-buffer SIZE\n                             Maximum pushed bytes buffered per client\n  --kixel-peer-pushes N      Maximum pushed tracks per peer\n  --kixel-peer-push-groups N\n                             Maximum queued pushed groups per peer\n  --kixel-peer-push-buffer SIZE\n                             Maximum pushed bytes buffered per peer\n  --revoked-cert HASH        Revoke a certificate chain hash\n  -h, --help                 Print this help\n  -V, --version              Print version"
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
    let NodeConfig {
        relay,
        policy,
        proxy,
    } = cli.resolve()?;
    relay.log.init()?;
    let mut relay = moq_relay::Relay::load(relay).await?;
    spawn_proxies(&proxy, &relay).await?;
    let admissions = relay
        .admissions()
        .context("kixel relay did not expose embedded admissions")?;
    tokio::spawn(admit_loop(admissions, policy));
    relay.run().await
}

#[cfg(test)]
mod test {
    use super::*;

    pub(crate) fn prefixes(values: &[&str]) -> moq_net::Prefixes {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    fn peer_admission(leaf: &str) -> PeerAdmission {
        PeerAdmission {
            id: "edge-a".into(),
            root: Some("tenant-a".into()),
            cert_hashes: [leaf.into()].into_iter().collect(),
            publish: prefixes(&["pub"]),
            subscribe: prefixes(&["sub"]),
            push: prefixes(&["push"]),
            listen: prefixes(&["listen"]),
            dial: prefixes(&["dial"]),
            accept: prefixes(&["accept"]),
        }
    }

    pub(crate) fn tls_request(leaf: &str, chain: &[&str]) -> moq_auth::Request {
        let mut request = moq_auth::Request::new("test", moq_auth::Transport::Quic, "/tenant-a");
        let mut peer = moq_auth::Peer::new("edge-a", leaf);
        peer.chain = chain.iter().map(|hash| (*hash).into()).collect();
        request.tls = Some(peer);
        request
    }

    #[test]
    fn raw_tokens_are_not_a_cli_option() {
        let error = Cli::parse([OsString::from("--token"), OsString::from("jwt")]).unwrap_err();
        assert!(error.contains("unrecognized argument"));
    }
    #[test]
    fn proxy_cli_forms_are_explicit_and_distinct_from_quic_listen() {
        let cli = Cli::parse([
            OsString::from("expose"),
            OsString::from("ssh"),
            OsString::from("127.0.0.1:22"),
            OsString::from("dial"),
            OsString::from("ssh"),
            OsString::from("--bind"),
            OsString::from("127.0.0.1:2222"),
            OsString::from("--listen"),
            OsString::from("0.0.0.0:443"),
        ])
        .unwrap();
        assert_eq!(cli.expose[0].path, "ssh");
        assert_eq!(cli.expose[0].target, "127.0.0.1:22");
        assert_eq!(cli.dial[0].bind, "127.0.0.1:2222");
        assert_eq!(cli.listen.as_deref(), Some("0.0.0.0:443"));

        let cli = Cli::parse([
            OsString::from("--expose=echo=127.0.0.1:9000"),
            OsString::from("--dial=127.0.0.1:9001=echo"),
            OsString::from("--allow-non-loopback"),
        ])
        .unwrap();
        assert_eq!(cli.expose[0].path, "echo");
        assert_eq!(cli.dial[0].path, "echo");
        assert!(cli.allow_non_loopback);
    }
    #[test]
    fn dial_rejects_non_loopback_by_default() {
        let cli = Cli {
            dial: vec![DialMapping {
                path: "ssh".into(),
                bind: "0.0.0.0:2222".into(),
            }],
            ..Default::default()
        };
        let error = cli.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));
    }
    #[test]
    fn every_dial_bind_form_rejects_non_loopback_by_default() {
        let command = Cli::parse([
            OsString::from("dial"),
            OsString::from("ssh"),
            OsString::from("--bind"),
            OsString::from("0.0.0.0:2222"),
        ])
        .unwrap();
        let error = command.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));

        let option = Cli::parse([OsString::from("--dial=0.0.0.0:2222=ssh")]).unwrap();
        let error = option.resolve().err().unwrap().to_string();
        assert!(error.contains("not loopback"));

        let path =
            std::env::temp_dir().join(format!("kixel-loopback-config-{}", std::process::id()));
        std::fs::write(&path, "[[dial]]\npath = \"ssh\"\nbind = \"0.0.0.0:2222\"\n").unwrap();
        let config = Cli {
            config: Some(path.clone()),
            ..Default::default()
        };
        let error = config.resolve().err().unwrap().to_string();
        std::fs::remove_file(path).unwrap();
        assert!(error.contains("not loopback"));
    }
    #[test]
    fn dial_config_is_loaded_as_kixel_settings() {
        let path = std::env::temp_dir().join(format!("kixel-dial-config-{}", std::process::id()));
        std::fs::write(
            &path,
            "[[dial]]\npath = \"ssh\"\nbind = \"127.0.0.1:2222\"\n",
        )
        .unwrap();
        let (_, settings) = load_file(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(settings.dial[0].path, "ssh");
        assert_eq!(settings.dial[0].bind, "127.0.0.1:2222");
    }
    #[test]
    fn public_listener_never_reuses_mesh_identity() {
        let cli = Cli {
            listen: Some("127.0.0.1:0".into()),
            listen_cert: Some("public.pem".into()),
            listen_key: Some("public.key".into()),
            cluster_listen: Some("127.0.0.1:0".into()),
            mesh_ca: vec!["mesh-ca.pem".into()],
            peer_cert: Some("mesh.pem".into()),
            peer_key: Some("mesh.key".into()),
            ..Default::default()
        };
        let config = cli
            .clone()
            .resolve()
            .expect("separate public and mesh identities");
        assert_eq!(
            config.relay.listen.config.tls.cert,
            [PathBuf::from("public.pem")]
        );
        assert_eq!(
            config.relay.listen.config.tls.key,
            [PathBuf::from("public.key")]
        );
        assert_eq!(
            config.relay.cluster.listen.cert,
            [PathBuf::from("mesh.pem")]
        );
        assert_eq!(config.relay.cluster.listen.key, [PathBuf::from("mesh.key")]);
        assert_eq!(
            config.relay.connect.tls.cert,
            Some(PathBuf::from("mesh.pem"))
        );
        assert_eq!(
            config.relay.connect.tls.key,
            Some(PathBuf::from("mesh.key"))
        );

        let mut missing_public = cli;
        missing_public.listen_cert = None;
        missing_public.listen_key = None;
        assert!(
            missing_public.resolve().is_err(),
            "mesh identity does not silently become the public certificate"
        );
    }
    #[test]
    fn peer_defaults_are_scoped() {
        let peer = Endpoint::from_url("moqt://127.0.0.1:443".into());
        assert!(peer.push.values().is_empty());
        assert!(peer.listen.values().is_empty());
        assert!(peer.dial.values().is_empty());
        assert!(peer.accept.values().is_empty());
        assert!(
            prefixes_or_all(&PrefixInput::Many(Vec::new()))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn cli_peer_can_pin_leaf_hashes_without_bearer_tokens() {
        let hash = "ab".repeat(32);
        let cli = Cli::parse([
            OsString::from("--peer"),
            OsString::from(format!("moqt://127.0.0.1:443,cert={hash}")),
        ])
        .unwrap();
        assert_eq!(cli.peers[0].url, "moqt://127.0.0.1:443");
        assert_eq!(cli.peers[0].cert_hashes[0].as_str(), hash);
    }
    #[test]
    fn hashes_are_compared_canonically() {
        assert_eq!(normalize_hash(&"aa".repeat(32)).unwrap(), "aa".repeat(32));
        assert_eq!(
            normalize_hash(&format!("SHA256:{}", "AA:".repeat(32))).unwrap(),
            "aa".repeat(32)
        );
    }
    #[test]
    fn peer_admission_rejects_revoked_intermediate_before_matching_leaf() {
        let leaf = "11".repeat(32);
        let intermediate = "22".repeat(32);
        let policy = Policy {
            auth_key: None,
            peers: vec![peer_admission(&leaf)],
            revoked_certs: [intermediate.clone()].into_iter().collect(),
            kixel: true,
            active: Arc::new(Mutex::new(HashMap::new())),
        };
        assert!(
            policy
                .admit(&tls_request(&leaf, &[&leaf, &intermediate]))
                .is_err()
        );
    }
    #[test]
    fn peer_admission_grants_root_and_directional_kixel_rights() {
        let leaf = "33".repeat(32);
        let policy = Policy {
            auth_key: None,
            peers: vec![peer_admission(&leaf)],
            revoked_certs: BTreeSet::new(),
            kixel: true,
            active: Arc::new(Mutex::new(HashMap::new())),
        };
        let (grant, lease) = policy.admit(&tls_request(&leaf, &[&leaf])).unwrap();
        assert_eq!(grant.root.as_deref(), Some("tenant-a"));
        assert_eq!(grant.link, Some(moq_auth::Link::Peer));
        assert_eq!(grant.dial, prefixes(&["dial"]));
        assert_eq!(grant.push, prefixes(&["push"]));
        assert_eq!(grant.listen, prefixes(&["listen"]));
        assert!(lease.is_some());

        let mut disabled = policy;
        disabled.kixel = false;
        let (grant, _) = disabled.admit(&tls_request(&leaf, &[&leaf])).unwrap();
        assert!(grant.push.is_empty() && grant.listen.is_empty());
    }
    #[test]
    fn client_jwt_query_helpers_ignore_empty_values_but_detect_duplicates() {
        assert!(has_jwt_query(Some("jwt=")));
        assert_eq!(query_jwts(Some("a=1&jwt=one&jwt=two")), vec!["one", "two"]);
        assert_eq!(query_jwts(Some("a=1&jwt=")), Vec::<String>::new());
    }
    #[test]
    fn resolve_sets_upstream_and_peer_scopes_without_transit_defaults() {
        let token_path =
            std::env::temp_dir().join(format!("kixel-test-token-{}", std::process::id()));
        let payload = serde_json::to_string(&moq_auth::Claims::default()).unwrap();
        let token = format!(
            "e30.{}.sig",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
        );
        std::fs::write(&token_path, token).unwrap();
        let mut upstream = Endpoint::from_url("https://upstream.example/".into());
        upstream.publish = PrefixInput::One("tenant-a".into());
        upstream.subscribe = PrefixInput::One("tenant-a".into());
        upstream.token_file = Some(token_path.clone());
        let mut peer = Endpoint::from_url("moqt://peer.example/".into());
        peer.publish = PrefixInput::One("tenant-a".into());
        peer.subscribe = PrefixInput::One("tenant-a".into());
        let config = Cli {
            kixel: Some(true),
            upstreams: vec![upstream],
            peers: vec![peer],
            listen_cert: Some(PathBuf::from("listen.pem")),
            listen_key: Some(PathBuf::from("listen.key")),
            mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
            peer_cert: Some(PathBuf::from("peer.pem")),
            peer_key: Some(PathBuf::from("peer.key")),
            ..Default::default()
        }
        .resolve()
        .unwrap();
        std::fs::remove_file(token_path).unwrap();
        assert_eq!(config.relay.cluster.connect.len(), 2);
        let upstream = &config.relay.cluster.connect[0];
        assert!(upstream.upstream());
        assert_eq!(upstream.cost(), Some(UPSTREAM_COST));
        assert_eq!(upstream.dial(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.accept(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.push(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.listen(), Some(&moq_net::Prefixes::new()));
        assert_eq!(upstream.import(), Some(&prefixes(&["tenant-a"])));
        assert_eq!(upstream.export(), Some(&prefixes(&["tenant-a"])));
        let peer = &config.relay.cluster.connect[1];
        assert!(!peer.upstream());
        assert_eq!(peer.cost(), Some(LOCAL_COST));
        assert_eq!(peer.dial(), Some(&moq_net::Prefixes::new()));
        assert_eq!(peer.accept(), Some(&moq_net::Prefixes::new()));
        assert_eq!(peer.push(), Some(&moq_net::Prefixes::new()));
        assert_eq!(peer.listen(), Some(&moq_net::Prefixes::new()));
    }

    #[test]
    fn push_routing_enables_kixel_and_keeps_directional_peer_scopes() {
        let mut peer = Endpoint::from_url("moqt://peer.example/".into());
        peer.push = PrefixInput::One("ingest".into());
        peer.listen = PrefixInput::One("collect".into());
        let config = Cli {
            peers: vec![peer],
            listen_cert: Some(PathBuf::from("listen.pem")),
            listen_key: Some(PathBuf::from("listen.key")),
            mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
            peer_cert: Some(PathBuf::from("peer.pem")),
            peer_key: Some(PathBuf::from("peer.key")),
            ..Default::default()
        }
        .resolve()
        .unwrap();
        assert_eq!(config.relay.kixel.enabled, Some(true));
        let peer = &config.relay.cluster.connect[0];
        assert_eq!(peer.push(), Some(&prefixes(&["ingest"])));
        assert_eq!(peer.listen(), Some(&prefixes(&["collect"])));

        let mut disabled = Cli {
            peers: vec![Endpoint {
                push: PrefixInput::One("ingest".into()),
                ..Endpoint::from_url("moqt://peer.example/".into())
            }],
            kixel: Some(false),
            listen_cert: Some(PathBuf::from("listen.pem")),
            listen_key: Some(PathBuf::from("listen.key")),
            mesh_ca: vec![PathBuf::from("mesh-ca.pem")],
            peer_cert: Some(PathBuf::from("peer.pem")),
            peer_key: Some(PathBuf::from("peer.key")),
            ..Default::default()
        };
        assert!(disabled.clone().resolve().is_err());
        disabled.kixel = Some(true);
        assert!(disabled.resolve().is_ok());
    }

    #[test]
    fn kixel_push_limits_are_available_from_cli_and_config() {
        let cli = Cli::parse([
            OsString::from("--listen-cert"),
            OsString::from("listen.pem"),
            OsString::from("--listen-key"),
            OsString::from("listen.key"),
            OsString::from("--kixel-client-pushes"),
            OsString::from("3"),
            OsString::from("--kixel-client-push-groups"),
            OsString::from("4"),
            OsString::from("--kixel-client-push-buffer"),
            OsString::from("2KiB"),
            OsString::from("--kixel-peer-pushes"),
            OsString::from("5"),
            OsString::from("--kixel-peer-push-groups"),
            OsString::from("6"),
            OsString::from("--kixel-peer-push-buffer"),
            OsString::from("3KiB"),
        ])
        .unwrap()
        .resolve()
        .unwrap();
        assert_eq!(
            (
                cli.relay.kixel.client.pushes,
                cli.relay.kixel.client.push_groups,
                cli.relay.kixel.client.push_buffer.resolve().unwrap(),
            ),
            (3, 4, Some(2 << 10))
        );
        assert_eq!(
            (
                cli.relay.kixel.peer.pushes,
                cli.relay.kixel.peer.push_groups,
                cli.relay.kixel.peer.push_buffer.resolve().unwrap(),
            ),
            (5, 6, Some(3 << 10))
        );

        let path = std::env::temp_dir().join(format!(
            "kixel-push-limits-{}-{}.toml",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        std::fs::write(
            &path,
            "[kixel]\nenabled = true\n[kixel.client]\npushes = 7\npush_groups = 8\npush_buffer = \"4KiB\"\n[kixel.peer]\npushes = 9\npush_groups = 10\npush_buffer = \"5KiB\"\n",
        )
        .unwrap();
        let config = Cli {
            config: Some(path.clone()),
            listen_cert: Some(PathBuf::from("listen.pem")),
            listen_key: Some(PathBuf::from("listen.key")),
            ..Default::default()
        }
        .resolve()
        .unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(config.relay.kixel.client.pushes, 7);
        assert_eq!(config.relay.kixel.client.push_groups, 8);
        assert_eq!(
            config.relay.kixel.client.push_buffer.resolve().unwrap(),
            Some(4 << 10)
        );
        assert_eq!(config.relay.kixel.peer.pushes, 9);
        assert_eq!(config.relay.kixel.peer.push_groups, 10);
        assert_eq!(
            config.relay.kixel.peer.push_buffer.resolve().unwrap(),
            Some(5 << 10)
        );
    }
}

#[cfg(test)]
#[path = "integration.rs"]
mod integration;
