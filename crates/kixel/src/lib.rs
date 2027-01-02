//! The `kixel` node, a small policy wrapper around `moq-relay`.

mod cli;
mod config;
mod control;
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
pub(crate) use proxy::{ExposeRuntime, FdBudget, bridge_tcp_tunnel, run_expose};

pub use proxy::{DialMapping, ExposeMapping, Proxies, ProxyConfig, ProxyProtocol};

pub async fn run() -> Result<()> {
    moq_tokio::crypto::install_default();
    let cli = match Cli::parse(std::env::args_os().skip(1)).map_err(anyhow::Error::msg)? {
        cli::Parsed::Answer(text) => {
            println!("{text}");
            return Ok(());
        }
        cli::Parsed::Run(cli) => cli,
    };
    let control = cli
        .control
        .as_deref()
        .map(|url| control::Control::new(url, cli.control_token_file.as_deref()))
        .transpose()?;
    let node = cli.resolve()?;
    node.relay.log.init()?;
    proxy::raise_nofile_limit();
    if let Some(control) = control {
        return control.run(node).await;
    }
    let NodeConfig {
        relay,
        policy,
        proxy,
    } = node;
    let relay = moq_relay::Relay::load(relay).await?;
    let proxies = spawn_proxies(&proxy, &relay).await?;
    run_node(relay, policy, proxies).await
}

async fn run_node(
    mut relay: moq_relay::Relay,
    policy: policy::Policy,
    proxies: proxy::Proxies,
) -> Result<()> {
    let mut tasks = proxies.tasks;
    let trigger = relay.shutdown_trigger().clone();
    let admissions = relay
        .admissions()
        .context("kixel relay did not expose embedded admissions")?;
    tasks.spawn(async move {
        admit_loop(admissions, policy).await;
        Ok(())
    });
    tasks.spawn(relay.run());
    let mut result = Ok(());
    // Every task is node-scoped. Any exit (including a panic) starts the
    // same idempotent drain, and we keep joining through the first failure.
    while let Some(joined) = tasks.join_next().await {
        trigger.start();
        let next = joined.context("node task failed").and_then(|result| result);
        result = result.and(next);
    }
    result
}

#[cfg(test)]
mod test;

#[cfg(test)]
mod integration;
