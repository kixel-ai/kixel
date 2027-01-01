//! Command-line parsing for the kixel node.

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::PathBuf,
};

use crate::config::{DialMappingFile, Endpoint, EndpointInput, ExposeMappingFile};

#[derive(Debug, usage_rs::Cli)]
#[usage(
    bin = "kixel",
    version = env!("CARGO_PKG_VERSION"),
    unknown_flags = "error",
    args_override_self = false
)]
struct UsageCli {
    /// Load settings from a TOML file.
    #[usage(long, visible_alias = "file")]
    config: Option<PathBuf>,
    /// Public MoQ client QUIC listener.
    #[usage(long)]
    listen: Option<String>,
    /// Public listener certificate PEM.
    #[usage(long)]
    listen_cert: Option<PathBuf>,
    /// Public listener private key PEM.
    #[usage(long)]
    listen_key: Option<PathBuf>,
    /// mTLS-only peer QUIC listener.
    #[usage(long)]
    cluster_listen: Option<String>,
    /// Full kixel.ai node control URL.
    #[usage(long)]
    control: Option<String>,
    /// File containing the control bearer credential (or KIXEL_CONTROL_TOKEN).
    #[usage(long)]
    control_token_file: Option<PathBuf>,
    /// JWT verification JWK.
    #[usage(long)]
    auth_key: Option<PathBuf>,
    /// Mesh CA PEM, repeatable.
    #[usage(long)]
    mesh_ca: Vec<PathBuf>,
    /// Mesh leaf certificate PEM.
    #[usage(long)]
    peer_cert: Option<PathBuf>,
    /// Mesh leaf private key PEM.
    #[usage(long)]
    peer_key: Option<PathBuf>,
    /// JWT file for upstream links.
    #[usage(long)]
    token_file: Option<PathBuf>,
    /// Enable kixel-00-wip tunnels and anycast push/listen routing.
    #[usage(long, default_missing = "true", num_args = 0..=1, require_equals = true)]
    kixel: Option<String>,
    /// Maximum pushed tracks per client. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_client_pushes: Option<usize>,
    /// Maximum queued pushed groups per client. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_client_push_groups: Option<usize>,
    /// Maximum pushed bytes buffered per client. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_client_push_buffer: Option<String>,
    /// Maximum pushed tracks per peer. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_peer_pushes: Option<usize>,
    /// Maximum queued pushed groups per peer. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_peer_push_groups: Option<usize>,
    /// Maximum pushed bytes buffered per peer. Enables kixel unless explicitly disabled.
    #[usage(long)]
    kixel_peer_push_buffer: Option<String>,
    /// Static upstream relay URL, repeatable.
    #[usage(long)]
    upstream: Vec<String>,
    /// Static mTLS peer URL[,cert=HASH], repeatable.
    #[usage(long)]
    peer: Vec<String>,
    /// Revoke a certificate chain hash, repeatable.
    #[usage(long)]
    revoked_cert: Vec<String>,
    /// Expose PATH=HOST:PORT or PATH=udp://HOST:PORT, repeatable.
    #[usage(long)]
    expose: Vec<String>,
    /// Bind ADDR=PATH or udp://ADDR=PATH, repeatable.
    #[usage(long)]
    dial: Vec<String>,
    /// Allow dial listeners outside loopback.
    #[usage(long, default_missing = "true", num_args = 0..=1, require_equals = true)]
    allow_non_loopback: Option<String>,
}

#[derive(Debug)]
pub(crate) enum Parsed {
    Run(Box<Cli>),
    Answer(String),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Cli {
    pub(crate) config: Option<PathBuf>,
    pub(crate) listen: Option<String>,
    pub(crate) listen_cert: Option<PathBuf>,
    pub(crate) listen_key: Option<PathBuf>,
    pub(crate) cluster_listen: Option<String>,
    pub(crate) control: Option<String>,
    pub(crate) control_token_file: Option<PathBuf>,
    pub(crate) auth_key: Option<PathBuf>,
    pub(crate) mesh_ca: Vec<PathBuf>,
    pub(crate) peer_cert: Option<PathBuf>,
    pub(crate) peer_key: Option<PathBuf>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) kixel: Option<bool>,
    pub(crate) kixel_client_pushes: Option<usize>,
    pub(crate) kixel_client_push_groups: Option<usize>,
    pub(crate) kixel_client_push_buffer: Option<String>,
    pub(crate) kixel_peer_pushes: Option<usize>,
    pub(crate) kixel_peer_push_groups: Option<usize>,
    pub(crate) kixel_peer_push_buffer: Option<String>,
    pub(crate) upstreams: Vec<Endpoint>,
    pub(crate) peers: Vec<Endpoint>,
    pub(crate) revoked_certs: BTreeSet<String>,
    pub(crate) expose: Vec<ExposeMappingFile>,
    pub(crate) dial: Vec<DialMappingFile>,
    pub(crate) allow_non_loopback: Option<bool>,
}

impl Cli {
    pub(crate) fn parse<I>(args: I) -> Result<Parsed, String>
    where
        I: IntoIterator<Item = OsString>,
    {
        let args: Vec<_> = args.into_iter().collect();
        // Never let diagnostics for another argument include an inline credential.
        for flag in ["--token", "--control-token"] {
            if args.iter().any(|arg| {
                arg.as_encoded_bytes()
                    .strip_prefix(flag.as_bytes())
                    .is_some_and(|rest| rest.starts_with(b"="))
            }) {
                return Err(format!("error: unrecognized argument: {flag}"));
            }
        }
        let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let parsed = match UsageCli::parse_from(&refs) {
            Ok(parsed) => parsed,
            Err(usage_rs::Error::Help { cmd, long }) => {
                let text = usage_rs::help::render(UsageCli::spec(), cmd, long)
                    .unwrap_or_else(|| "kixel help unavailable".to_owned());
                return Ok(Parsed::Answer(text));
            }
            Err(usage_rs::Error::Version { .. }) => {
                return Ok(Parsed::Answer(format!(
                    "kixel {}",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            Err(usage_rs::Error::UnknownFlag { token }) => {
                let token = String::from_utf8_lossy(token);
                let name = token
                    .split_once('=')
                    .map_or(token.as_ref(), |(name, _)| name);
                return Err(format!("error: unrecognized argument: {name}"));
            }
            Err(error) => {
                return Err(usage_rs::render_failure(UsageCli::spec(), &refs, &error)
                    .trim_end()
                    .to_owned());
            }
        };
        parsed
            .into_cli(std::env::var_os("KIXEL_TOKEN_FILE"))
            .map(Box::new)
            .map(Parsed::Run)
    }
}

impl UsageCli {
    fn into_cli(self, env_token: Option<OsString>) -> Result<Cli, String> {
        let token_file = self
            .token_file
            .or_else(|| env_token.filter(|path| !path.is_empty()).map(PathBuf::from));
        let allow_non_loopback = self
            .allow_non_loopback
            .map(|value| crate::config::parse_bool(&value))
            .transpose()?;
        let expose = self
            .expose
            .into_iter()
            .map(|mapping| {
                let (path, target) = mapping
                    .rsplit_once('=')
                    .filter(|(path, target)| !path.is_empty() && !target.is_empty())
                    .ok_or_else(|| "--expose needs PATH=HOST:PORT".to_owned())?;
                Ok(ExposeMappingFile {
                    protocol: None,
                    path: path.to_owned(),
                    target: target.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let dial = self
            .dial
            .into_iter()
            .map(|mapping| {
                let (bind, path) = mapping
                    .split_once('=')
                    .filter(|(bind, path)| !bind.is_empty() && !path.is_empty())
                    .ok_or_else(|| "--dial needs BIND_ADDR=PATH".to_owned())?;
                Ok(DialMappingFile {
                    protocol: None,
                    path: path.to_owned(),
                    bind: bind.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let peers = self
            .peer
            .into_iter()
            .map(Endpoint::from_cli_peer)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Cli {
            config: self.config,
            listen: self.listen,
            listen_cert: self.listen_cert,
            listen_key: self.listen_key,
            cluster_listen: self.cluster_listen,
            control: self.control,
            control_token_file: self.control_token_file,
            auth_key: self.auth_key,
            mesh_ca: self.mesh_ca,
            peer_cert: self.peer_cert,
            peer_key: self.peer_key,
            token_file,
            kixel: self
                .kixel
                .map(|value| crate::config::parse_bool(&value))
                .transpose()?,
            kixel_client_pushes: self.kixel_client_pushes,
            kixel_client_push_groups: self.kixel_client_push_groups,
            kixel_client_push_buffer: self.kixel_client_push_buffer,
            kixel_peer_pushes: self.kixel_peer_pushes,
            kixel_peer_push_groups: self.kixel_peer_push_groups,
            kixel_peer_push_buffer: self.kixel_peer_push_buffer,
            upstreams: self
                .upstream
                .into_iter()
                .map(|url| EndpointInput::Url(url).into_endpoint())
                .collect(),
            peers,
            revoked_certs: self.revoked_cert.into_iter().collect(),
            expose,
            dial,
            allow_non_loopback,
        })
    }
}

#[cfg(test)]
mod test;
