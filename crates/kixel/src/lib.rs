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
pub(crate) const IMPLEMENTATION: &str = concat!("kixel/", env!("CARGO_PKG_VERSION"));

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

pub(crate) fn build_relay(
    config: moq_relay::Config,
) -> (moq_relay::Builder, moq_relay::shutdown::Trigger) {
    let drain_timeout = config
        .drain_timeout
        .map(Into::into)
        .unwrap_or(moq_relay::DEFAULT_DRAIN_TIMEOUT);
    let (cluster_trigger, cluster_shutdown) = moq_relay::shutdown::Observer::new(drain_timeout);
    let builder = moq_relay::Relay::builder(config)
        .with_implementation(IMPLEMENTATION)
        .with_cluster_shutdown(cluster_shutdown);
    (builder, cluster_trigger)
}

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
    let (builder, cluster_trigger) = build_relay(relay);
    let relay = builder.load().await?;
    let proxies = spawn_proxies(&proxy, &relay).await?;
    run_node(relay, cluster_trigger, policy, proxies).await
}

async fn run_node(
    mut relay: moq_relay::Relay,
    cluster_trigger: moq_relay::shutdown::Trigger,
    policy: policy::Policy,
    proxies: proxy::Proxies,
) -> Result<()> {
    let mut proxies = proxies.tasks;
    let trigger = relay.shutdown_trigger().clone();
    let shutdown = relay.shutdown().clone();
    let admissions = relay
        .admissions()
        .context("kixel relay did not expose embedded admissions")?;
    let mut admit = tokio::task::JoinSet::new();
    admit.spawn(async move {
        admit_loop(admissions, policy).await;
    });
    let mut relay_task = tokio::task::JoinSet::new();
    relay_task.spawn(relay.run());
    let mut external_drained = std::pin::pin!(shutdown.drained());
    let mut cluster_started = false;
    let mut result = Ok(());

    let start_all = |cluster_started: &mut bool| {
        trigger.start();
        cluster_trigger.start();
        *cluster_started = true;
    };

    // Keep `cluster_trigger` alive until fired. Normal shutdown drains
    // external listeners first, then starts the cluster drain. Any fatal task
    // exit or relay exit fires both triggers immediately so shutdown never stalls.
    while !relay_task.is_empty() || !admit.is_empty() || !proxies.is_empty() {
        tokio::select! {
            biased;
            _ = &mut external_drained, if !cluster_started && !relay_task.is_empty() => {
                cluster_trigger.start();
                cluster_started = true;
            }
            Some(joined) = relay_task.join_next(), if !relay_task.is_empty() => {
                start_all(&mut cluster_started);
                let next = joined.context("node task failed").and_then(|res| res);
                result = result.and(next);
            }
            Some(joined) = admit.join_next(), if !admit.is_empty() => {
                if let Err(err) = joined {
                    start_all(&mut cluster_started);
                    result = result.and(Err(err).context("node task failed"));
                } else if !relay_task.is_empty() {
                    start_all(&mut cluster_started);
                }
            }
            Some(joined) = proxies.join_next(), if !proxies.is_empty() => {
                let next = joined.context("node task failed").and_then(|res| res);
                let external_draining = kio::Waiter::noop()
                    .poll_future(std::pin::pin!(shutdown.clone().started()))
                    .is_ready();
                if next.is_err() || !external_draining {
                    start_all(&mut cluster_started);
                }
                result = result.and(next);
            }
        }
    }
    result
}

#[cfg(test)]
mod test;

#[cfg(test)]
mod integration;
