//! Configuration loading and resolution for the kixel node.

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use kixel_config::{
    Bind, Credentials, DialError, EndpointError, JwtError, PathError, PeerError, Pins, RootError,
    Source, Tls, UpstreamToken, UrlError,
};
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

fn selected<T: Default>(source: Option<Source>, cli: T, file: T) -> T {
    match source {
        Some(Source::Cli) => cli,
        Some(Source::File) => file,
        None => T::default(),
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
        file.expose.extend(self.expose);
        file.dial.extend(self.dial);
        file.upstream
            .extend(self.upstreams.into_iter().map(EndpointInput::from));
        file.peer
            .extend(self.peers.into_iter().map(EndpointInput::from));
        file.revoked_certs.extend(self.revoked_certs);
        let revoked_certs: BTreeSet<String> = file
            .revoked_certs
            .iter()
            .map(|hash| normalize_hash(hash))
            .collect::<Result<_>>()?;

        let listener = &relay.cluster.listen;
        let plan = kixel_config::resolve(kixel_config::Settings {
            control: self.control.is_some(),
            control_token: self.control_token_file.is_some(),
            peers: file.peer.len(),
            upstreams: file.upstream.len(),
            revocations: revoked_certs.len(),
            cli: Credentials {
                auth_key: self.auth_key.is_some(),
                token_file: self.token_file.is_some(),
                mesh: Tls {
                    cert: self.peer_cert.is_some(),
                    key: self.peer_key.is_some(),
                    root: !self.mesh_ca.is_empty(),
                },
            },
            file: Credentials {
                auth_key: file.auth_key.is_some(),
                token_file: file.token_file.is_some(),
                mesh: Tls {
                    cert: file.peer_cert.is_some(),
                    key: file.peer_key.is_some(),
                    root: !file.mesh_ca.is_empty(),
                },
            },
            listener: Tls {
                cert: !listener.cert.is_empty(),
                key: !listener.key.is_empty(),
                root: !listener.root.is_empty(),
            },
            connect_tls: relay.connect.tls != Default::default(),
            stats: relay.stats != Default::default(),
            tier: relay.cluster.tier.is_some(),
            cli_kixel: self.kixel,
            file_kixel: file.kixel.as_ref().and_then(KixelSetting::enabled),
            cli_allow: self.allow_non_loopback,
            file_allow: file.allow_non_loopback,
        })
        .map_err(anyhow::Error::msg)?;
        let token_file = selected(plan.token_file, self.token_file, file.token_file);
        let peer_cert = selected(plan.peer_cert, self.peer_cert, file.peer_cert);
        let peer_key = selected(plan.peer_key, self.peer_key, file.peer_key);
        let mesh_ca = selected(plan.mesh_ca, self.mesh_ca, file.mesh_ca);
        let auth_key = selected(plan.auth_key, self.auth_key, file.auth_key)
            .as_ref()
            .map(moq_auth::VerifyingKey::from_file)
            .transpose()
            .context("failed to load --auth-key")?;
        let routing = kixel_config::routing(
            plan.enabled,
            relay.kixel.client != Default::default(),
            relay.kixel.peer != Default::default(),
            file.expose.len(),
            file.dial.len(),
            file.upstream.iter().map(EndpointInput::routing).collect(),
            file.peer.iter().map(EndpointInput::routing).collect(),
        )
        .map_err(anyhow::Error::msg)?;
        let kixel = routing.enabled;
        let proxy = resolve_proxies(file.expose, file.dial, plan.allow_non_loopback)?;
        if let Some(cert) = peer_cert {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.cert = vec![cert.clone()];
            }
            relay.connect.tls.cert = Some(cert);
        }
        if let Some(key) = peer_key {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.key = vec![key.clone()];
            }
            relay.connect.tls.key = Some(key);
        }
        if !mesh_ca.is_empty() {
            if relay.cluster.listen.bind.is_some() {
                relay.cluster.listen.root = mesh_ca.clone();
            }
            relay.connect.tls.root = mesh_ca;
            relay.connect.tls.system_roots.get_or_insert(true);
        }
        // The public listener is JWT-only. Keep the mesh CA on the dedicated
        // cluster listener and never ask local clients for certificates.
        relay.listen.config.tls.root.clear();
        relay.auth = moq_relay::auth::Config::default();
        relay.cluster.connect.clear();
        relay.cluster.token = None;
        relay.kixel.enabled = Some(kixel);
        let public = &relay.listen.config.tls;
        let client = &relay.connect.tls;
        let server = &relay.cluster.listen;
        kixel_config::validate_tls(
            plan.control,
            routing,
            !public.cert.is_empty(),
            !public.key.is_empty(),
            !public.generate.is_empty(),
            Tls {
                cert: client.cert.is_some(),
                key: client.key.is_some(),
                root: !client.root.is_empty(),
            },
            server.bind.is_some(),
            Tls {
                cert: !server.cert.is_empty(),
                key: !server.key.is_empty(),
                root: !server.root.is_empty(),
            },
        )
        .map_err(anyhow::Error::msg)?;

        for input in file.upstream {
            let endpoint = input.into_endpoint();
            let url =
                kixel_config::upstream_url(endpoint.url.as_deref()).map_err(anyhow::Error::msg)?;
            let parsed = secure_url(url)?;
            let source =
                kixel_config::upstream_token(endpoint.token_file.is_some(), token_file.is_some())
                    .map_err(|()| {
                    anyhow::anyhow!("upstream {url} needs token_file or KIXEL_TOKEN_FILE")
                })?;
            let path = match source {
                UpstreamToken::Endpoint => endpoint.token_file.as_ref(),
                UpstreamToken::Global => token_file.as_ref(),
            }
            .context("missing selected upstream credential")?;
            let token = read_token(path)?;
            let url_root = parsed.path().trim_matches('/');
            upstream_root(&token, url_root)?;
            let local_root = endpoint.root.as_deref().unwrap_or(url_root);
            let mut peer = moq_relay::cluster::Peer::new(url)
                .with_token(token)
                .with_upstream(true)
                .with_cost(endpoint.cost.unwrap_or(UPSTREAM_COST));
            if !local_root.is_empty() {
                peer = peer.with_root(local_root);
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
        let mut peers = kixel_config::Peers::new(revoked_certs.iter().cloned().collect());
        for input in file.peer {
            let endpoint = input.into_endpoint();
            kixel_config::peer_credentials(endpoint.token_file.is_some())
                .map_err(anyhow::Error::msg)?;
            let cert_hashes: BTreeSet<String> = endpoint
                .cert_hashes
                .iter()
                .map(|hash| normalize_hash(hash.as_str()))
                .collect::<Result<_>>()?;
            let pins = peers
                .register(cert_hashes.iter().cloned().collect())
                .map_err(|hash| anyhow::anyhow!("duplicate peer certificate hash {hash}"))?;
            let url = kixel_config::peer_url(endpoint.url.as_deref(), cert_hashes.len())
                .map_err(anyhow::Error::msg)?;
            if let Some(url) = url {
                ensure_secure_url(url)?;
            }
            let id = peers
                .identify(
                    endpoint.id,
                    url.map(str::to_owned),
                    cert_hashes.first().cloned(),
                )
                .map_err(|id| anyhow::anyhow!("duplicate peer id {id:?}"))?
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
                match pins {
                    Pins::Unpinned => relay.cluster.connect.push(peer),
                    Pins::Require(pins) => relay.cluster.connect.push(peer.with_fingerprints(pins)),
                    Pins::Revoked => {}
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
        let (url, hashes) = kixel_config::peer(&value).map_err(|error| match error {
            PeerError::Url => "--peer needs a URL",
            PeerError::Metadata => "--peer metadata must use cert=HASH",
        })?;
        Ok(Self {
            cert_hashes: hashes.into_iter().map(CertificateHash::Text).collect(),
            ..Self::from_url(url)
        })
    }
}

impl From<Endpoint> for EndpointInput {
    fn from(endpoint: Endpoint) -> Self {
        Self::Object(Box::new(endpoint))
    }
}

impl EndpointInput {
    pub(crate) fn into_endpoint(self) -> Endpoint {
        match self {
            Self::Url(url) => Endpoint::from_url(url),
            Self::Object(endpoint) => *endpoint,
        }
    }

    fn routing(&self) -> kixel_config::Endpoint {
        match self {
            Self::Url(_) => kixel_config::Endpoint {
                url: true,
                dial: false,
                accept: false,
                push: false,
                listen: false,
            },
            Self::Object(endpoint) => kixel_config::Endpoint {
                url: endpoint.url.is_some(),
                dial: !endpoint.dial.values().is_empty(),
                accept: !endpoint.accept.values().is_empty(),
                push: !endpoint.push.values().is_empty(),
                listen: !endpoint.listen.values().is_empty(),
            },
        }
    }
}

pub(crate) fn load_file(path: &Path) -> Result<(moq_relay::Config, FileSettings)> {
    let body = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut settings: FileSettings =
        toml::from_str(&body).with_context(|| format!("failed to parse {}", path.display()))?;
    let mut table = std::mem::take(&mut settings.relay);
    // The scalar `kixel = true` belongs to this wrapper. moq-relay also needs
    // the table form, for its client and peer limits.
    if let Some(KixelSetting::Table(kixel)) = &settings.kixel {
        table.insert("kixel".into(), kixel.clone().into());
    }
    let section = |name: &str| table.get(name).and_then(toml::Value::as_table);
    let nested = |name, sub: &str| {
        section(name)
            .and_then(|t| t.get(sub))
            .and_then(toml::Value::as_table)
    };
    let fields = |section: Option<&toml::Table>| Tls {
        cert: section.is_some_and(|t| t.contains_key("cert")),
        key: section.is_some_and(|t| t.contains_key("key")),
        root: section.is_some_and(|t| t.contains_key("root")),
    };
    let cluster = |key: &str| section("cluster").is_some_and(|t| t.contains_key(key));
    let listen = nested("cluster", "listen");
    kixel_config::validate_tables(kixel_config::Tables {
        auth: table.contains_key("auth"),
        connect: cluster("connect"),
        token: cluster("token"),
        api: cluster("api"),
        lan: cluster("lan"),
        public_root: fields(nested("listen", "tls")).root,
        wrapper: Tls {
            cert: settings.peer_cert.is_some(),
            key: settings.peer_key.is_some(),
            root: !settings.mesh_ca.is_empty(),
        },
        client: fields(nested("connect", "tls")),
        server: fields(listen),
        cluster_listen: settings.cluster_listen.is_some(),
        bind: listen.is_some_and(|t| t.contains_key("bind")),
        web: table.contains_key("web"),
        internal: table.contains_key("internal"),
    })
    .map_err(anyhow::Error::msg)?;
    Ok((
        table.try_into().context("invalid relay configuration")?,
        settings,
    ))
}
fn parse_bind(value: &str) -> Result<moq_tokio::listen::Bind> {
    value
        .parse()
        .map_err(|err| anyhow::anyhow!("invalid listen address {value:?}: {err}"))
}
pub(crate) fn parse_bool(value: &str) -> Result<bool, String> {
    kixel_config::parse_bool(value).ok_or_else(|| format!("invalid boolean {value:?}"))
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
#[cfg(test)]
pub(crate) fn token_root(token: &str) -> Result<String> {
    upstream_root(token, "")
}

pub(crate) fn upstream_root(token: &str, url_root: &str) -> Result<String> {
    use base64::DecodeError;

    let bytes = kixel_config::token_payload(token).map_err(|error| {
        let error = match error {
            JwtError::Missing => return anyhow::anyhow!("upstream token has no JWT payload"),
            JwtError::InvalidByte(index, byte) => DecodeError::InvalidByte(index, byte),
            JwtError::Length(len) => DecodeError::InvalidLength(len),
            JwtError::Padding => DecodeError::InvalidPadding,
            JwtError::LastSymbol(offset, symbol, symbol_value) => DecodeError::InvalidLastSymbol {
                offset,
                symbol,
                symbol_value,
            },
        };
        anyhow::Error::new(error).context("upstream token payload is not base64url")
    })?;
    // Deserialize the complete upstream type. A separate root-only JSON
    // schema would silently accept claims which moq_auth rejects.
    let claims = serde_json::from_slice::<moq_auth::Claims>(&bytes)
        .map(|claims| kixel_config::Claims { root: claims.root })
        .map_err(|error| error.to_string());
    kixel_config::token_root(claims, url_root).map_err(|error| match error {
        RootError::Claims(reason) => {
            anyhow::Error::msg(reason).context("upstream token payload is not a MoQ claims object")
        }
        RootError::Invalid(root, error) => {
            anyhow::Error::new(prefix_error(error)).context(format!("invalid token root {root:?}"))
        }
        RootError::Disjoint(root) => {
            anyhow::anyhow!("upstream token root {root} does not overlap URL root {url_root:?}")
        }
    })
}
pub(crate) fn normalize_hash(hash: &str) -> Result<String> {
    let bytes = kixel_config::normalize_hash(hash).map_err(anyhow::Error::msg)?;
    String::from_utf8(bytes).context("invalid UTF-8 in normalized certificate hash")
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
    let url = url::Url::parse(value).with_context(|| format!("invalid peer URL {value:?}"))?;
    kixel_config::ensure_secure_url(
        url.scheme().as_bytes(),
        url.query().unwrap_or_default().as_bytes(),
        !url.username().is_empty(),
        url.password().is_some(),
    )
    .map_err(|error| {
        anyhow::anyhow!(match error {
            UrlError::Plaintext => "peer URL must use TLS (https, moqt, moql, wss, or tls)",
            UrlError::Jwt => "peer URL cannot carry a JWT; use token_file or KIXEL_TOKEN_FILE",
            UrlError::Userinfo => "peer URL cannot carry userinfo credentials",
        })
    })?;
    Ok(url)
}

fn prefix_error(error: kixel_config::InvalidPrefix) -> moq_net::InvalidPrefix {
    use kixel_config::InvalidPrefix as From;
    use moq_net::InvalidPrefix as To;
    match error {
        From::Wildcard(text) => To::Wildcard(text),
        From::EmptySegment => To::EmptySegment,
        From::InvalidSegment(segment) => To::InvalidSegment(segment),
        From::TooManySegments => To::TooManySegments,
        From::TooLong => To::TooLong,
    }
}

fn parse_prefixes(values: &[String]) -> Result<moq_net::Prefixes> {
    values
        .iter()
        .map(|value| {
            kixel_config::prefix(value)
                .map_err(prefix_error)
                .and_then(str::parse::<moq_auth::Prefix>)
                .map_err(|err| anyhow::anyhow!("invalid prefix {value:?}: {err}"))
        })
        .collect()
}

fn proxy_endpoint<'a>(
    address: &'a str,
    protocol: Option<&str>,
) -> Result<(ProxyProtocol, &'a str)> {
    let (udp, address) =
        kixel_config::proxy_endpoint(address, protocol).map_err(|error| match error {
            EndpointError::Protocol => anyhow::anyhow!(
                "unsupported proxy protocol {:?}",
                protocol.unwrap_or_default()
            ),
            EndpointError::Scheme => anyhow::anyhow!(
                "unsupported proxy protocol {:?}",
                address.split("://").next().unwrap_or_default()
            ),
            EndpointError::Conflict => {
                anyhow::anyhow!("proxy protocol conflicts with endpoint scheme")
            }
            EndpointError::Empty => anyhow::anyhow!("proxy address cannot be empty"),
            EndpointError::Multiple => anyhow::anyhow!("multiple proxy endpoint schemes"),
        })?;
    Ok((
        if udp {
            ProxyProtocol::Udp
        } else {
            ProxyProtocol::Tcp
        },
        address,
    ))
}

fn proxy_path(path: &str) -> Result<moq_net::Path> {
    use kixel_config::Error as From;
    use moq_net::path::Error as To;
    match kixel_config::proxy_path(path) {
        Ok(valid) => moq_net::Path::new(valid),
        Err(PathError::Empty) => anyhow::bail!("proxy path cannot be empty"),
        Err(PathError::Invalid(error)) => Err(match error {
            From::TooLong => To::TooLong,
            From::EmptySegment => To::EmptySegment,
            From::InvalidEscape => To::InvalidEscape,
            From::TooDeep => To::TooDeep,
            From::Wildcard => To::Wildcard,
            From::Navigation => To::Navigation,
            From::ControlChar => To::ControlChar,
        }),
    }
    .with_context(|| format!("invalid proxy path {path:?}"))
}

fn resolve_proxies(
    expose: Vec<ExposeMappingFile>,
    dial: Vec<DialMappingFile>,
    allow_non_loopback: bool,
) -> Result<ProxyConfig> {
    let mut proxy = ProxyConfig::default();
    let mut mappings = kixel_config::Mappings::new();
    for mapping in expose {
        let (protocol, target) = proxy_endpoint(&mapping.target, mapping.protocol.as_deref())?;
        // Validate HOST:PORT without resolving DNS until a connection arrives.
        ensure!(
            kixel_config::valid_target(target, target.parse::<SocketAddr>().is_ok()),
            "invalid expose target {target:?}, expected HOST:PORT"
        );
        let path = proxy_path(&mapping.path)?;
        ensure!(
            mappings.expose(protocol == ProxyProtocol::Udp, path.as_str()),
            "duplicate {protocol:?} expose path {path}"
        );
        proxy.expose.push(ExposeMapping {
            protocol,
            path,
            target: target.to_owned(),
        });
    }
    for mapping in dial {
        let (protocol, bind) = proxy_endpoint(&mapping.bind, mapping.protocol.as_deref())?;
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("invalid dial bind address {bind:?}"))?;
        let address = match bind {
            SocketAddr::V4(addr) => Bind::V4(addr.ip().to_bits(), addr.port()),
            SocketAddr::V6(addr) => Bind::V6(addr.ip().to_bits(), addr.port(), addr.scope_id()),
        };
        let bind = match mappings.dial(protocol == ProxyProtocol::Udp, address, allow_non_loopback)
        {
            Ok(Bind::V4(ip, port)) => SocketAddr::from((std::net::Ipv4Addr::from_bits(ip), port)),
            Ok(Bind::V6(ip, port, scope)) => {
                std::net::SocketAddrV6::new(std::net::Ipv6Addr::from_bits(ip), port, 0, scope)
                    .into()
            }
            Err(DialError::NonLoopback) => anyhow::bail!(
                "dial bind address {bind} is not loopback; pass --allow-non-loopback or set allow_non_loopback = true"
            ),
            Err(DialError::Duplicate) => anyhow::bail!("duplicate {protocol:?} dial bind {bind}"),
        };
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

#[cfg(test)]
mod parity;
