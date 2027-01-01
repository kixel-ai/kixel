//! Configuration loading and resolution for the kixel node.

use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use serde::Deserialize;

use crate::{
    LOCAL_COST, UPSTREAM_COST,
    cli::Cli,
    policy::{PeerAdmission, Policy},
    proxy::{DialMapping, ExposeMapping, ProxyConfig},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum EndpointInput {
    Url(String),
    Object(Box<Endpoint>),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Endpoint {
    pub(crate) url: Option<String>,
    pub(crate) id: Option<String>,
    pub(crate) root: Option<String>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) cost: Option<u64>,
    pub(crate) cert_hashes: Vec<CertificateHash>,
    pub(crate) publish: PrefixInput,
    pub(crate) subscribe: PrefixInput,
    /// Prefixes where this outbound peer may push tracks into this node.
    /// Omission is intentionally empty because push is a separate capability.
    pub(crate) push: PrefixInput,
    /// Prefixes where this outbound peer may listen for pushed tracks.
    /// Omission is intentionally empty because listen is a separate capability.
    pub(crate) listen: PrefixInput,
    pub(crate) dial: PrefixInput,
    pub(crate) accept: PrefixInput,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum CertificateHash {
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
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Text(value) | Self::Object { hash: value, .. } => value,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
pub(crate) enum PrefixInput {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}
impl PrefixInput {
    pub(crate) fn values(&self) -> &[String] {
        match self {
            Self::None => &[],
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct FileSettings {
    pub(crate) auth_key: Option<PathBuf>,
    pub(crate) mesh_ca: Vec<PathBuf>,
    pub(crate) peer_cert: Option<PathBuf>,
    pub(crate) peer_key: Option<PathBuf>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) kixel: Option<KixelSetting>,
    pub(crate) upstream: Vec<EndpointInput>,
    pub(crate) peer: Vec<EndpointInput>,
    pub(crate) revoked_certs: Vec<String>,
    pub(crate) cluster_listen: Option<String>,
    pub(crate) expose: Vec<ExposeMappingFile>,
    pub(crate) dial: Vec<DialMappingFile>,
    pub(crate) allow_non_loopback: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExposeMappingFile {
    pub(crate) path: String,
    #[serde(alias = "host")]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) protocol: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DialMappingFile {
    pub(crate) path: String,
    pub(crate) bind: String,
    #[serde(default)]
    pub(crate) protocol: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum KixelSetting {
    Bool(bool),
    Table { enabled: Option<bool> },
}

impl KixelSetting {
    pub(crate) fn enabled(&self) -> Option<bool> {
        match self {
            Self::Bool(enabled) => Some(*enabled),
            Self::Table { enabled } => *enabled,
        }
    }
}

impl Cli {
    pub(crate) fn resolve(self) -> Result<NodeConfig> {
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
        let limit_routing = self.kixel_client_pushes.is_some()
            || self.kixel_client_push_groups.is_some()
            || self.kixel_client_push_buffer.is_some()
            || self.kixel_peer_pushes.is_some()
            || self.kixel_peer_push_groups.is_some()
            || self.kixel_peer_push_buffer.is_some();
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
                protocol: None,
            }));
        file.dial
            .extend(self.dial.into_iter().map(|mapping| DialMappingFile {
                path: mapping.path,
                bind: mapping.bind,
                protocol: None,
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

        ensure!(
            self.control.is_some() || self.control_token_file.is_none(),
            "--control-token-file needs --control"
        );
        if self.control.is_some() {
            ensure!(
                file.peer.is_empty()
                    && file.upstream.is_empty()
                    && revoked_certs.is_empty()
                    && file.auth_key.is_none()
                    && file.token_file.is_none()
                    && file.mesh_ca.is_empty()
                    && file.peer_cert.is_none()
                    && file.peer_key.is_none()
                    && file
                        .kixel
                        .as_ref()
                        .and_then(KixelSetting::enabled)
                        .is_none()
                    && relay.cluster.listen.cert.is_empty()
                    && relay.cluster.listen.key.is_empty()
                    && relay.cluster.listen.root.is_empty()
                    && relay.connect.tls == Default::default(),
                "--control owns peers, upstreams, credentials, mesh TLS, revocations and kixel.enabled"
            );
        }
        let auth_key = file
            .auth_key
            .as_ref()
            .map(moq_auth::VerifyingKey::from_file)
            .transpose()
            .context("failed to load --auth-key")?;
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
            None => endpoint_push_routing || proxy_routing || limit_routing,
        };
        let proxy = ProxyConfig {
            expose: file
                .expose
                .iter()
                .map(|mapping| {
                    crate::udp::with_protocol(mapping.target.clone(), mapping.protocol.as_deref())
                        .map(|target| ExposeMapping {
                            path: mapping.path.clone(),
                            target,
                        })
                })
                .collect::<Result<_>>()?,
            dial: file
                .dial
                .iter()
                .map(|mapping| {
                    crate::udp::with_protocol(mapping.bind.clone(), mapping.protocol.as_deref())
                        .map(|bind| DialMapping {
                            path: mapping.path.clone(),
                            bind,
                        })
                })
                .collect::<Result<_>>()?,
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
            let bind: std::net::SocketAddr = crate::udp::address(&mapping.bind)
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
        let has_outbound_peer = file.peer.iter().any(|input| match input {
            EndpointInput::Url(_) => true,
            EndpointInput::Object(endpoint) => endpoint.url.is_some(),
        });
        let has_inbound_peer = file.peer.iter().any(|input| match input {
            EndpointInput::Url(_) => false,
            EndpointInput::Object(endpoint) => endpoint.url.is_none(),
        });
        if has_outbound_peer {
            ensure!(
                !relay.connect.tls.root.is_empty()
                    && relay.connect.tls.cert.is_some()
                    && relay.connect.tls.key.is_some(),
                "local peers need --mesh-ca, --peer-cert, and --peer-key for [connect.tls] mTLS"
            );
        }
        ensure!(
            !has_inbound_peer || relay.cluster.listen.bind.is_some(),
            "inbound-only peers need --cluster-listen"
        );
        ensure!(
            self.control.is_some()
                || relay.cluster.listen.bind.is_none()
                || (!relay.cluster.listen.root.is_empty()
                    && !relay.cluster.listen.cert.is_empty()
                    && !relay.cluster.listen.key.is_empty()),
            "--cluster-listen needs --mesh-ca, --peer-cert, and --peer-key"
        );

        for input in file.upstream {
            let endpoint = input.into_endpoint();
            let url = endpoint.url.context("upstream URL cannot be empty")?;
            ensure!(!url.is_empty(), "upstream URL cannot be empty");
            ensure_secure_url(&url)?;
            let token_path = endpoint.token_file.as_ref().or(file.token_file.as_ref());
            let token = token_path.map(|path| read_token(path)).transpose()?;
            ensure!(
                token.is_some(),
                "upstream {url} needs token_file or KIXEL_TOKEN_FILE"
            );
            let root_from_token = token.as_deref().map(token_root).transpose()?;
            let url_root = url::Url::parse(&url)
                .with_context(|| format!("invalid upstream URL {url:?}"))?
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
            let mut peer = moq_relay::cluster::Peer::new(url)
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
            ensure!(
                endpoint.token_file.is_none(),
                "local peers use [connect.tls] mTLS and cannot use a JWT token"
            );
            let cert_hashes: BTreeSet<String> = endpoint
                .cert_hashes
                .iter()
                .map(|hash| normalize_hash(hash.as_str()))
                .collect::<Result<_>>()?;
            let url = endpoint.url.clone();
            if let Some(url) = &url {
                ensure!(!url.is_empty(), "peer URL cannot be empty");
                ensure_secure_url(url)?;
            } else {
                ensure!(
                    !cert_hashes.is_empty(),
                    "inbound-only peers need at least one cert_hashes entry"
                );
            }
            let id = endpoint
                .id
                .clone()
                .or_else(|| url.clone())
                .or_else(|| cert_hashes.iter().next().cloned())
                .context("peer needs id or URL")?;
            let publish = prefixes_or_all(&endpoint.publish)?;
            let subscribe = prefixes_or_all(&endpoint.subscribe)?;
            let push = prefixes_or_empty(&endpoint.push)?;
            let listen = prefixes_or_empty(&endpoint.listen)?;
            let dial = prefixes_or_empty(&endpoint.dial)?;
            let accept = prefixes_or_empty(&endpoint.accept)?;
            if let Some(url) = url {
                let mut peer = moq_relay::cluster::Peer::new(url)
                    .with_cost(endpoint.cost.unwrap_or(LOCAL_COST));
                if let Some(root) = endpoint.root.clone() {
                    peer = peer.with_root(root);
                }
                if kixel {
                    peer = peer
                        .with_dial(dial.clone())
                        .with_accept(accept.clone())
                        .with_push(push.clone())
                        .with_listen(listen.clone());
                }
                peer = peer
                    .with_import(publish.clone())
                    .with_export(subscribe.clone());
                if cert_hashes.is_empty() {
                    relay.cluster.connect.push(peer);
                } else {
                    let pins: Vec<_> = cert_hashes.difference(&revoked_certs).collect();
                    if !pins.is_empty() {
                        relay.cluster.connect.push(peer.with_fingerprints(pins));
                    }
                }
            }
            admission_peers.push(PeerAdmission {
                id,
                root: endpoint.root,
                cert_hashes,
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
                auth_key: auth_key
                    .map(|key| moq_auth::VerifyingSet::new([key]))
                    .transpose()?,
                peers: admission_peers,
                revoked_certs,
                kixel,
                active: Arc::new(Mutex::new(HashMap::new())),
            },
            proxy,
        })
    }
}

pub(crate) struct NodeConfig {
    pub(crate) relay: moq_relay::Config,
    pub(crate) policy: Policy,
    pub(crate) proxy: ProxyConfig,
}

impl Endpoint {
    pub(crate) fn from_url(url: String) -> Self {
        Self {
            url: Some(url),
            ..Default::default()
        }
    }

    pub(crate) fn from_cli_peer(value: String) -> Result<Self, String> {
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
    pub(crate) fn into_endpoint(self) -> Endpoint {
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

pub(crate) fn load_file(path: &Path) -> Result<(moq_relay::Config, FileSettings)> {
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
        // The scalar `kixel = true` belongs to this wrapper. Keep the table form
        // so moq-relay receives its client and peer limits.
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
        let has_root = |section: Option<&toml::Value>| {
            section
                .and_then(toml::Value::as_table)
                .is_some_and(|table| table.contains_key("root"))
        };
        let listen_tls_root = table
            .get("listen")
            .and_then(toml::Value::as_table)
            .and_then(|listen| listen.get("tls"));
        ensure!(
            !has_root(listen_tls_root),
            "[listen.tls] root is not supported by kixel; public listeners are JWT-only"
        );
        let web = table.get("web").and_then(toml::Value::as_table);
        ensure!(
            !has_root(table.get("web")) && !has_root(web.and_then(|web| web.get("https"))),
            "[web] root and [web.https] root are not supported by kixel; public listeners are JWT-only"
        );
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
pub(crate) fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!("invalid boolean {value:?}")),
    }
}
pub(crate) fn read_token(path: &Path) -> Result<String> {
    let token = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read token file {}", path.display()))?;
    ensure!(
        !token.trim().is_empty(),
        "token file {} is empty",
        path.display()
    );
    Ok(token.trim().to_owned())
}
pub(crate) fn token_root(token: &str) -> Result<String> {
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
pub(crate) fn normalize_hash(hash: &str) -> Result<String> {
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
pub(crate) fn prefixes_or_all(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    match input {
        PrefixInput::None => Ok(moq_net::Prefixes::all()),
        _ => parse_prefixes(input.values()),
    }
}
pub(crate) fn prefixes_or_empty(input: &PrefixInput) -> Result<moq_net::Prefixes> {
    match input {
        PrefixInput::None => Ok(moq_net::Prefixes::new()),
        _ => parse_prefixes(input.values()),
    }
}
pub(crate) fn ensure_secure_url(value: &str) -> Result<()> {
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
