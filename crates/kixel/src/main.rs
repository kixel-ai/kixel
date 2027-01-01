//! The `kixel` node, a small policy wrapper around `moq-relay`.

mod cli;
mod config;
mod policy;
mod proxy;
mod udp;

use anyhow::{Context, Result};

pub(crate) const LOCAL_COST: u64 = 1;
pub(crate) const UPSTREAM_COST: u64 = 2;

pub(crate) use cli::Cli;
pub(crate) use config::NodeConfig;
#[cfg(test)]
pub(crate) use config::{
    CertificateHash, Endpoint, KixelSetting, PrefixInput, prefixes_or_all, prefixes_or_empty,
};
pub(crate) use policy::admit_loop;
#[cfg(test)]
pub(crate) use policy::{PeerAdmission, Policy};
pub(crate) use proxy::spawn_proxies;
#[cfg(test)]
pub(crate) use proxy::{ExposeRuntime, PROXY_MAX_CONNECTIONS, bridge_tcp_tunnel, run_expose};

#[tokio::main]
async fn main() -> Result<()> {
    moq_tokio::crypto::install_default();
    let cli = match Cli::parse(std::env::args_os().skip(1)).map_err(anyhow::Error::msg)? {
        cli::Parsed::Answer(text) => {
            println!("{text}");
            return Ok(());
        }
        cli::Parsed::Run(cli) => cli,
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
mod test;

#[cfg(test)]
mod integration;
