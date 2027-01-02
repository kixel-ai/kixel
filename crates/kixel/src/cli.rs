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
    args_override_self = false,
    // `control` reads KIXEL_CONTROL_TOKEN itself so that the secret never enters
    // the parser. The installer reads KIXEL_INSTALL_DIR.
    unknown_env(prefix = "KIXEL_", allow("KIXEL_CONTROL_TOKEN", "KIXEL_INSTALL_DIR"))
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
    #[usage(long, env = "KIXEL_TOKEN_FILE")]
    token_file: Option<PathBuf>,
    /// Enable kixel-00-wip tunnels and anycast push/listen routing.
    #[usage(long, default_missing = "true", num_args = 0..=1, require_equals = true)]
    kixel: Option<String>,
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
        use kixel_config::CliError;
        use usage_rs::Error;

        let args: Vec<_> = args.into_iter().collect();
        let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let unknown = unknown_variables();
        let render = |error| {
            usage_rs::render_failure(UsageCli::spec(), &refs, &error)
                .trim_end()
                .to_owned()
        };
        let bytes = refs
            .iter()
            .map(|arg| arg.as_encoded_bytes().to_vec())
            .collect();
        let parsed = match kixel_config::parse_args(bytes, !unknown.is_empty()) {
            Ok(fields) => UsageCli::from_fields(fields).map_err(render)?,
            Err(CliError::Token) => return Err("error: unrecognized argument: --token".into()),
            Err(CliError::ControlToken) => {
                return Err("error: unrecognized argument: --control-token".into());
            }
            Err(CliError::Help(long)) => {
                let text = usage_rs::help::render(UsageCli::spec(), UsageCli::command(), long)
                    .unwrap_or_else(|| "kixel help unavailable".to_owned());
                return Ok(Parsed::Answer(text));
            }
            Err(CliError::Version) => {
                return Ok(Parsed::Answer(format!(
                    "kixel {}",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            Err(CliError::Unknown(name)) => {
                return Err(format!(
                    "error: unrecognized argument: {}",
                    String::from_utf8_lossy(&name)
                ));
            }
            Err(CliError::Unexpected(token)) => {
                return Err(render(Error::UnexpectedArg { token: &token }));
            }
            Err(CliError::Missing(flag)) => {
                return Err(render(Error::MissingFlagValue {
                    flag: UsageCli::command().flags[flag as usize],
                }));
            }
            Err(CliError::Duplicate(flag)) => {
                return Err(render(Error::DuplicateFlag {
                    name: UsageCli::command().flags[flag as usize].name,
                }));
            }
            Err(CliError::Environment) => {
                return Err(render(Error::UnknownEnv(Box::new(usage_rs::UnknownEnv {
                    prefix: "KIXEL_",
                    names: unknown,
                }))));
            }
        };
        parsed
            .into_cli(std::env::var_os("KIXEL_TOKEN_FILE"))
            .map(Box::new)
            .map(Parsed::Run)
    }
}

// Environment values never enter the parser. On Windows names are case-insensitive.
fn unknown_variables() -> Vec<String> {
    let mut names: Vec<_> = std::env::vars_os()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .filter(|name| kixel_config::unknown_env(&fold(name)))
        .collect();
    names.sort_by_cached_key(|name| fold(name).into_owned());
    names
}

fn fold(name: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) {
        name.chars()
            .map(|c| {
                let mut upper = c.to_uppercase();
                match (upper.next(), upper.next()) {
                    (Some(one), None) => one,
                    _ => c,
                }
            })
            .collect::<String>()
            .into()
    } else {
        name.into()
    }
}

// Keep usage-rs's platform conversions, command metadata and diagnostic renderer.
// Parsing, including flag precedence and refusals, belongs to kixel_config.
impl UsageCli {
    fn from_fields(
        args: kixel_config::Arguments,
    ) -> Result<Self, usage_rs::Error<'static, 'static>> {
        let path = |raw: Option<Vec<u8>>, name| {
            raw.map(|bytes| {
                usage_rs::os_string_from_bytes(bytes)
                    .map(PathBuf::from)
                    .map_err(|bad| usage_rs::invalid_os_value(name, bad))
            })
            .transpose()
        };
        let text = |raw: Option<Vec<u8>>, name| {
            raw.map(|bytes| {
                String::from_utf8(bytes).map_err(|bad| usage_rs::invalid_utf8_value(name, bad))
            })
            .transpose()
        };
        Ok(Self {
            config: path(args.config, "config")?,
            listen: text(args.listen, "listen")?,
            listen_cert: path(args.listen_cert, "listen-cert")?,
            listen_key: path(args.listen_key, "listen-key")?,
            cluster_listen: text(args.cluster_listen, "cluster-listen")?,
            control: text(args.control, "control")?,
            control_token_file: path(args.control_token_file, "control-token-file")?,
            auth_key: path(args.auth_key, "auth-key")?,
            mesh_ca: usage_rs::os_values(args.mesh_ca, "mesh-ca")?,
            peer_cert: path(args.peer_cert, "peer-cert")?,
            peer_key: path(args.peer_key, "peer-key")?,
            token_file: path(args.token_file, "token-file")?,
            kixel: text(args.kixel, "kixel")?,
            upstream: usage_rs::utf8_values(args.upstream, "upstream")?,
            peer: usage_rs::utf8_values(args.peer, "peer")?,
            revoked_cert: usage_rs::utf8_values(args.revoked_cert, "revoked-cert")?,
            expose: usage_rs::utf8_values(args.expose, "expose")?,
            dial: usage_rs::utf8_values(args.dial, "dial")?,
            allow_non_loopback: text(args.allow_non_loopback, "allow-non-loopback")?,
        })
    }

    fn into_cli(self, env_token: Option<OsString>) -> Result<Cli, String> {
        use kixel_config::TokenSource;
        let token_file = match kixel_config::token_file(
            self.token_file
                .as_ref()
                .map(|path| !path.as_os_str().is_empty()),
            env_token.as_ref().map(|path| !path.is_empty()),
        ) {
            TokenSource::Flag => self.token_file,
            TokenSource::Environment => env_token.map(PathBuf::from),
            TokenSource::File => None,
        };
        let allow_non_loopback = self
            .allow_non_loopback
            .map(|value| crate::config::parse_bool(&value))
            .transpose()?;
        let expose = self
            .expose
            .into_iter()
            .map(|mapping| {
                let (path, target) = kixel_config::mapping(&mapping, true)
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
                let (bind, path) = kixel_config::mapping(&mapping, false)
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

#[cfg(test)]
mod parity;
