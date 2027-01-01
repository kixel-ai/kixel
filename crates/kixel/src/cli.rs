//! Command-line parsing for the kixel node.

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::PathBuf,
};

use crate::config::{Endpoint, EndpointInput};
use crate::proxy::{DialMapping, ExposeMapping};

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
    #[usage(long, default_missing = "true")]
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
    #[usage(long, default_missing = "true")]
    allow_non_loopback: Option<String>,
    #[usage(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, usage_rs::Subcommands)]
enum Command {
    Expose(ExposeCommand),
    Dial(DialCommand),
}

#[derive(Debug, usage_rs::Args)]
struct ExposeCommand {
    path: String,
    target: String,
}

#[derive(Debug, usage_rs::Args)]
struct DialCommand {
    path: String,
    #[usage(long)]
    bind: String,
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
    pub(crate) expose: Vec<ExposeMapping>,
    pub(crate) dial: Vec<DialMapping>,
    pub(crate) allow_non_loopback: bool,
}

impl Cli {
    pub(crate) fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = OsString>,
        I::IntoIter: Iterator<Item = OsString>,
    {
        let args = normalize_legacy_commands(args.into_iter().collect());
        let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let parsed = match UsageCli::parse_from(&refs) {
            Ok(parsed) => parsed,
            Err(usage_rs::Error::Help { cmd, long }) => {
                let text = usage_rs::help::render(UsageCli::spec(), cmd, long)
                    .unwrap_or_else(|| "kixel help unavailable".to_owned());
                println!("{text}");
                std::process::exit(0);
            }
            Err(usage_rs::Error::HelpAll { cmd }) => {
                let text = usage_rs::help::render_all(UsageCli::spec(), cmd)
                    .unwrap_or_else(|| "kixel help unavailable".to_owned());
                println!("{text}");
                std::process::exit(0);
            }
            Err(usage_rs::Error::Version { long }) => {
                let _ = long;
                println!("kixel {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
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
        parsed.into_cli()
    }
}

fn normalize_legacy_commands(args: Vec<OsString>) -> Vec<OsString> {
    let mut output = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        match args[index].to_string_lossy().as_ref() {
            "expose" if index + 2 < args.len() => {
                output.push(OsString::from("--expose"));
                output.push(OsString::from(format!(
                    "{}={}",
                    args[index + 1].to_string_lossy(),
                    args[index + 2].to_string_lossy()
                )));
                index += 3;
            }
            "dial" if index + 2 < args.len() => {
                let bind = args[index + 2].to_string_lossy();
                if bind == "--bind" && index + 3 < args.len() {
                    output.push(OsString::from("--dial"));
                    output.push(OsString::from(format!(
                        "{}={}",
                        args[index + 3].to_string_lossy(),
                        args[index + 1].to_string_lossy()
                    )));
                    index += 4;
                } else if let Some(bind) = bind.strip_prefix("--bind=") {
                    output.push(OsString::from("--dial"));
                    output.push(OsString::from(format!(
                        "{}={}",
                        bind,
                        args[index + 1].to_string_lossy()
                    )));
                    index += 3;
                } else {
                    output.push(args[index].clone());
                    index += 1;
                }
            }
            _ => {
                output.push(args[index].clone());
                index += 1;
            }
        }
    }
    output
}

impl UsageCli {
    fn into_cli(self) -> Result<Cli, String> {
        let token_file = self
            .token_file
            .or_else(|| std::env::var_os("KIXEL_TOKEN_FILE").map(PathBuf::from));
        let allow_non_loopback = self
            .allow_non_loopback
            .map(|value| crate::config::parse_bool(&value))
            .transpose()?
            .unwrap_or(false);
        let expose = self
            .expose
            .into_iter()
            .map(|mapping| {
                let (path, target) = mapping
                    .rsplit_once('=')
                    .filter(|(path, target)| !path.is_empty() && !target.is_empty())
                    .ok_or_else(|| "--expose needs PATH=HOST:PORT".to_owned())?;
                Ok(ExposeMapping {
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
                Ok(DialMapping {
                    path: path.to_owned(),
                    bind: bind.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut expose = expose;
        let mut dial = dial;
        match self.command {
            Some(Command::Expose(command)) => expose.push(ExposeMapping {
                path: command.path,
                target: command.target,
            }),
            Some(Command::Dial(command)) => dial.push(DialMapping {
                path: command.path,
                bind: command.bind,
            }),
            None => {}
        }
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
