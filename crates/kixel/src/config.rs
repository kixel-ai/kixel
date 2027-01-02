//! Configuration loading and resolution for the kixel node.

use std::{
    collections::{BTreeSet, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use serde::Deserialize;

use crate::{
    LOCAL_COST, UPSTREAM_COST,
    cli::Cli,
    policy::{PeerAdmission, Policy},
    proxy::{DialMapping, ExposeMapping, ProxyConfig, ProxyProtocol},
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
    #[serde(skip)]
    pub(crate) has_listen_table: bool,
    /// Everything this wrapper does not own, which moq-relay validates.
    #[serde(flatten)]
    relay: toml::Table,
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
    Table(toml::Table),
}

impl KixelSetting {
    pub(crate) fn enabled(&self) -> Option<bool> {
        match self {
            Self::Bool(enabled) => Some(*enabled),
            Self::Table(table) => table.get("enabled").and_then(toml::Value::as_bool),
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
        let public_listener_requested = match relay.listen.config.enabled {
            Some(enabled) => enabled,
            None => {
                file.has_listen_table
                    || self.listen.is_some()
                    || self.listen_cert.is_some()
                    || self.listen_key.is_some()
            }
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
        let limit_routing =
            relay.kixel.client != Default::default() || relay.kixel.peer != Default::default();
        file.expose.extend(self.expose);
        file.dial.extend(self.dial);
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
            ensure!(
                relay.stats == Default::default() && relay.cluster.tier.is_none(),
                "--control owns stats and cluster.tier"
            );
        }
        if !public_listener_requested {
            ensure!(
                file.auth_key.is_none(),
                "--auth-key cannot be used when the public listener is disabled"
            );
        }
        let auth_key = file
            .auth_key
            .as_ref()
            .map(moq_auth::VerifyingKey::from_file)
            .transpose()
            .map_err(|error| match error {
                moq_auth::Error::Io(err) => anyhow::Error::new(err),
                // Deserialization errors can quote the key file contents.
                _ => anyhow::anyhow!("invalid verification key"),
            })
            .context("failed to load --auth-key")?;
        let needs_kixel = limit_routing
            || !file.expose.is_empty()
            || !file.dial.is_empty()
            || file
                .upstream
                .iter()
                .chain(&file.peer)
                .any(EndpointInput::has_kixel_routing);
        let kixel = file
            .kixel
            .as_ref()
            .and_then(KixelSetting::enabled)
            .unwrap_or(needs_kixel);
        ensure!(
            kixel || !needs_kixel,
            "kixel.enabled=true is required for dial/accept/push/listen routing, TCP/UDP proxies or kixel limits"
        );
        let proxy = resolve_proxies(
            file.expose,
            file.dial,
            self.allow_non_loopback.unwrap_or(file.allow_non_loopback),
        )?;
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
            relay.connect.tls.system_roots.get_or_insert(true);
        }
        // The public listener is JWT-only. Keep the mesh CA on the dedicated
        // cluster listener and never ask local clients for certificates.
        relay.listen.config.tls.root.clear();
        relay.auth = moq_relay::auth::Config::default();
        relay.cluster.connect.clear();
        relay.cluster.token = None;
        relay.cluster.standby.get_or_insert(true);
        relay.kixel.enabled = Some(kixel);
        if public_listener_requested {
            ensure!(
                relay.listen.config.tls.cert.is_empty() == relay.listen.config.tls.key.is_empty()
                    && ((!relay.listen.config.tls.cert.is_empty()
                        && !relay.listen.config.tls.key.is_empty())
                        || !relay.listen.config.tls.generate.is_empty()),
                "public listener needs [listen.tls] cert/key, [listen.tls] generate, or --listen-cert and --listen-key"
            );
        } else {
            relay.listen.config.enabled = Some(false);
            ensure!(
                relay.listen.config.tls.cert.is_empty()
                    && relay.listen.config.tls.key.is_empty()
                    && relay.listen.config.tls.generate.is_empty(),
                "--listen-cert, --listen-key, and [listen.tls] cannot be used when the public listener is disabled"
            );
            let has_unix = {
                #[cfg(unix)]
                {
                    relay.listen.config.unix != Default::default()
                }
                #[cfg(not(unix))]
                {
                    false
                }
            };
            ensure!(
                relay.listen.config.bind.is_none()
                    && relay.listen.config.tcp == Default::default()
                    && !has_unix
                    && relay.listen.routing == Default::default(),
                "public listener settings cannot be used when the public listener is disabled"
            );
            ensure!(
                relay.cluster.listen.bind.is_some()
                    || (relay.listen.config.reset.secret.is_none()
                        && relay.listen.config.timeout.is_none()
                        && relay.listen.config.version.is_empty()),
                "[listen] timeout, version, and [listen.reset] secret require a public listener or --cluster-listen"
            );
        }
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
            let parsed = secure_url(&url)?;
            let token_path = endpoint
                .token_file
                .as_ref()
                .or(file.token_file.as_ref())
                .context("upstream needs token_file or KIXEL_TOKEN_FILE")?;
            let token = read_token(token_path)?;
            let url_root = parsed.path().trim_matches('/').to_owned();
            upstream_root(&token, &url_root)?;
            let local_root = endpoint.root.clone().unwrap_or(url_root);
            let mut peer = moq_relay::cluster::Peer::new(url)
                .with_upstream(true)
                .with_priority(-1)
                .with_cost(endpoint.cost.unwrap_or(UPSTREAM_COST));
            if !local_root.is_empty() {
                peer = peer.with_root(local_root);
            }
            peer = peer.with_token(token);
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
        let mut peer_ids = HashSet::new();
        let mut peer_hashes = HashSet::new();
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
            for hash in &cert_hashes {
                ensure!(
                    peer_hashes.insert(hash.clone()),
                    "duplicate peer certificate hash {hash}"
                );
            }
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
            ensure!(peer_ids.insert(id.clone()), "duplicate peer id");
            let publish = prefixes_or_all(&endpoint.publish)?;
            let subscribe = prefixes_or_all(&endpoint.subscribe)?;
            let push = prefixes_or_empty(&endpoint.push)?;
            let listen = prefixes_or_empty(&endpoint.listen)?;
            let dial = prefixes_or_empty(&endpoint.dial)?;
            let accept = prefixes_or_empty(&endpoint.accept)?;
            if let Some(url) = url {
                let mut peer = moq_relay::cluster::Peer::new(url)
                    .with_cost(endpoint.cost.unwrap_or(LOCAL_COST));
                // Outbound peers default to the global root. Inbound grants
                // default to the requested path, so preserve an explicit "" there.
                if let Some(root) = endpoint.root.as_deref().filter(|root| !root.is_empty()) {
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
                    .with_export(crate::policy::peer_export(
                        endpoint.root.as_deref().unwrap_or_default(),
                        &subscribe,
                    )?);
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
        if !public_listener_requested {
            let has_mesh_path = self.control.is_some()
                || relay.cluster.listen.bind.is_some()
                || !relay.cluster.connect.is_empty();
            ensure!(
                has_mesh_path,
                "headless mode (public listener disabled) requires --control, --cluster-listen, at least one active peer, or at least one upstream"
            );
        }
        Ok(NodeConfig {
            relay,
            policy: Policy::new(auth_key, admission_peers, revoked_certs, kixel),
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

    fn has_kixel_routing(&self) -> bool {
        match self {
            Self::Url(_) => false,
            Self::Object(endpoint) => [
                &endpoint.dial,
                &endpoint.accept,
                &endpoint.push,
                &endpoint.listen,
            ]
            .iter()
            .any(|scope| !scope.values().is_empty()),
        }
    }
}

pub(crate) fn load_file(path: &Path) -> Result<(moq_relay::Config, FileSettings)> {
    let body = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    // Report locations, not TOML source lines or values from serde errors.
    // A malformed document can contain credentials even on an unrelated field.
    let mut settings: FileSettings = toml::from_str(&body).map_err(|err: toml::de::Error| {
        let location = err.span().map_or_else(String::new, |span| {
            let line = body.as_bytes()[..span.start]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1;
            format!(" at line {line}")
        });
        anyhow::anyhow!("failed to parse {}{location}", path.display())
    })?;
    let mut table = std::mem::take(&mut settings.relay);
    settings.has_listen_table = table.contains_key("listen");
    // The scalar `kixel = true` belongs to this wrapper. moq-relay also needs
    // the table form, for its client and peer limits.
    if let Some(KixelSetting::Table(kixel)) = &settings.kixel {
        table.insert("kixel".into(), kixel.clone().into());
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
    let section = |path: [&str; 2]| {
        table
            .get(path[0])
            .and_then(|outer| outer.get(path[1]))
            .and_then(toml::Value::as_table)
    };
    ensure!(
        !section(["listen", "tls"]).is_some_and(|tls| tls.contains_key("root")),
        "[listen.tls] root is not supported by kixel; public listeners are JWT-only"
    );
    // `resolve` writes each of these over the relay setting, losing its value.
    const CONNECT: [&str; 2] = ["connect", "tls"];
    const LISTEN: [&str; 2] = ["cluster", "listen"];
    let (cert, key) = (settings.peer_cert.is_some(), settings.peer_key.is_some());
    let root = !settings.mesh_ca.is_empty();
    for (name, set, path, key) in [
        ("peer_cert", cert, CONNECT, "cert"),
        ("peer_cert", cert, LISTEN, "cert"),
        ("peer_key", key, CONNECT, "key"),
        ("peer_key", key, LISTEN, "key"),
        ("mesh_ca", root, CONNECT, "root"),
        ("mesh_ca", root, LISTEN, "root"),
        (
            "cluster_listen",
            settings.cluster_listen.is_some(),
            LISTEN,
            "bind",
        ),
    ] {
        ensure!(
            !set || !section(path).is_some_and(|table| table.contains_key(key)),
            "{name} conflicts with [{}] {key}; set only one",
            path.join(".")
        );
    }
    for key in ["web", "internal"] {
        ensure!(
            !table.contains_key(key),
            "[{key}] is not supported by kixel"
        );
    }
    Ok((
        serde_path_to_error::deserialize(table)
            .map_err(|error| anyhow::anyhow!("invalid relay configuration at {}", error.path()))?,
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
pub(crate) fn upstream_root(token: &str, url_root: &str) -> Result<()> {
    let root = token_root(token)?;
    if !root.is_empty() && !url_root.is_empty() {
        let prefix = root
            .parse::<moq_auth::Prefix>()
            .map_err(|_| anyhow::anyhow!("invalid token root"))?;
        ensure!(
            prefix.overlaps(url_root),
            "upstream token root does not overlap URL root"
        );
    }
    Ok(())
}

fn token_root(token: &str) -> Result<String> {
    let payload = token
        .split('.')
        .nth(1)
        .context("upstream token has no JWT payload")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| anyhow::anyhow!("upstream token payload is not base64url"))?;
    let claims: moq_auth::Claims = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("upstream token payload is not a MoQ claims object"))?;
    Ok(claims.root)
}
pub(crate) fn normalize_hash(hash: &str) -> Result<String> {
    let hash = hash.trim();
    let hash = hash
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
        .map_or(hash, |_| &hash[7..]);
    if hash.contains(':') {
        // Also accept a separator after the last byte, as in older config files.
        ensure!(
            hash.strip_suffix(':')
                .unwrap_or(hash)
                .split(':')
                .all(|byte| byte.len() == 2),
            "certificate hash separators must delimit hexadecimal bytes"
        );
    }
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
    secure_url(value).map(drop)
}

fn secure_url(value: &str) -> Result<url::Url> {
    let url = url::Url::parse(value).context("invalid peer URL")?;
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
    Ok(url)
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

fn proxy_endpoint<'a>(
    address: &'a str,
    protocol: Option<&str>,
) -> Result<(ProxyProtocol, &'a str)> {
    let parse = |value| match value {
        "tcp" => Ok(ProxyProtocol::Tcp),
        "udp" => Ok(ProxyProtocol::Udp),
        _ => anyhow::bail!("unsupported proxy protocol {value:?}"),
    };
    let configured = protocol.map(parse).transpose()?;
    let (protocol, address) = match address.split_once("://") {
        Some((scheme, address)) => {
            let scheme = parse(scheme)?;
            ensure!(
                configured.is_none_or(|p| p == scheme),
                "proxy protocol conflicts with endpoint scheme"
            );
            (scheme, address)
        }
        None => (configured.unwrap_or(ProxyProtocol::Tcp), address),
    };
    ensure!(!address.is_empty(), "proxy address cannot be empty");
    ensure!(!address.contains("://"), "multiple proxy endpoint schemes");
    Ok((protocol, address))
}

fn proxy_path(path: &str) -> Result<moq_net::Path> {
    ensure!(!path.is_empty(), "proxy path cannot be empty");
    moq_net::Path::new(path).with_context(|| format!("invalid proxy path {path:?}"))
}

fn resolve_proxies(
    expose: Vec<ExposeMappingFile>,
    dial: Vec<DialMappingFile>,
    allow_non_loopback: bool,
) -> Result<ProxyConfig> {
    let mut proxy = ProxyConfig::default();
    let mut paths = HashSet::new();
    for mapping in expose {
        let (protocol, target) = proxy_endpoint(&mapping.target, mapping.protocol.as_deref())?;
        // Validate HOST:PORT without resolving DNS until a connection arrives.
        ensure!(
            target.parse::<SocketAddr>().is_ok()
                || target.rsplit_once(':').is_some_and(|(host, port)| {
                    !host.is_empty()
                        && !host.contains([':', '/', '[', ']', '@', '?', '#'])
                        && !host.contains(char::is_whitespace)
                        && port.parse::<u16>().is_ok()
                }),
            "invalid expose target {target:?}, expected HOST:PORT"
        );
        let path = proxy_path(&mapping.path)?;
        ensure!(
            paths.insert((protocol, path.clone())),
            "duplicate {protocol:?} expose path {path}"
        );
        proxy.expose.push(ExposeMapping {
            protocol,
            path,
            target: target.to_owned(),
        });
    }
    let mut binds = HashSet::new();
    for mapping in dial {
        let (protocol, bind) = proxy_endpoint(&mapping.bind, mapping.protocol.as_deref())?;
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid dial bind address {bind:?}"))?;
        ensure!(
            allow_non_loopback || bind.ip().is_loopback(),
            "dial bind address {bind} is not loopback; pass --allow-non-loopback or set allow_non_loopback = true"
        );
        ensure!(
            bind.port() == 0 || binds.insert((protocol, bind)),
            "duplicate {protocol:?} dial bind {bind}"
        );
        proxy.dial.push(DialMapping {
            protocol,
            path: proxy_path(&mapping.path)?,
            bind,
        });
    }
    Ok(proxy)
}

#[cfg(test)]
mod test;
