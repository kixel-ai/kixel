use crate::NodeConfig;
use crate::cli::{Cli, Parsed};
use std::ffi::OsString;
mod udp_warnings;
pub(crate) use udp_warnings::UdpWarnings;

pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Cli {
    match Cli::parse(args).unwrap() {
        Parsed::Run(cli) => *cli,
        Parsed::Answer(answer) => panic!("unexpected answer {answer}"),
    }
}

/// Resolve a node that a test runs, serving QUIC from the test's own runtime. By
/// default each listener starts a thread per core, and a suite of nodes at once
/// then runs a many-core host out of threads.
pub(crate) fn resolve(cli: Cli) -> NodeConfig {
    let mut config = cli.resolve().unwrap();
    config.relay.runtime.workers = moq_relay::runtime::Workers::Shared;
    config
}

pub(crate) fn prefixes(values: &[&str]) -> moq_net::Prefixes {
    values.iter().map(|value| value.parse().unwrap()).collect()
}

pub(crate) fn tls_request(leaf: &str, chain: &[&str]) -> moq_auth::Request {
    let mut request = moq_auth::Request::new("test", moq_auth::Transport::Quic, "/tenant-a");
    let mut peer = moq_auth::Peer::new("edge-a", leaf);
    peer.chain = chain.iter().map(|hash| (*hash).into()).collect();
    request.tls = Some(peer);
    request
}
