use crate::cli::{Cli, Parsed};
use std::ffi::OsString;

pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Cli {
    match Cli::parse(args).unwrap() {
        Parsed::Run(cli) => *cli,
        Parsed::Answer(answer) => panic!("unexpected answer {answer}"),
    }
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
