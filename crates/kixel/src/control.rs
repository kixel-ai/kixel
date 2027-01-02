//! The control plane issues credentials and complete policy snapshots. All
//! sessions, private keys and forwarding state stay on this node.
mod api;
mod identity;
mod lan;
mod report;
mod snapshot;
#[cfg(test)]
mod test;

use crate::NodeConfig;
use anyhow::{Context, Result};
use api::{Api, Feed, Phase};
use base64::Engine;
use identity::{Identity, State};
use snapshot::{Dials, Snapshot};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;

/// Counts every peer and uplink, leaving the default tier to local clients.
const CLUSTER_TIER: &str = "cluster";

pub(crate) struct Control {
    api: Api,
    dir: PathBuf,
    detector: std::sync::Arc<dyn lan::Detector>,
}

impl Control {
    pub fn new(url: &str, token_file: Option<&Path>) -> Result<Self> {
        let token = match token_file {
            Some(file) => crate::config::read_token(file)?,
            // `env::var` would quote a token that is not UTF-8 in its error.
            None => std::env::var_os("KIXEL_CONTROL_TOKEN")
                .context("--control needs --control-token-file or KIXEL_CONTROL_TOKEN")?
                .into_string()
                .ok()
                .context("KIXEL_CONTROL_TOKEN is not UTF-8")?,
        };
        let api = Api::new(url, token)?;
        let state = std::env::var_os("XDG_STATE_HOME")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
            .context("--control requires XDG_STATE_HOME or HOME")?;
        let sha = moq_crypto::provider::Sha256::new(&moq_tokio::crypto::provider())
            .context("SHA-256 unavailable")?;
        let name =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha.hash(url.as_bytes()));
        Ok(Self {
            api,
            detector: std::sync::Arc::new(lan::System),
            dir: state.join("kixel").join(name),
        })
    }

    pub async fn run(self, mut node: NodeConfig) -> Result<()> {
        let bind = node
            .relay
            .cluster
            .listen
            .bind
            .as_ref()
            .context("--control requires --cluster-listen")?
            .resolve()?;
        node.relay.cluster.listen.bind = Some(moq_tokio::listen::Bind::Addr(bind));
        let state = State::open(self.dir, bind, self.detector)?;
        let ip = state.advertised()?;
        let csr = state.csr(ip)?;
        state.configure(&mut node.relay);
        node.relay.cluster.tier = Some(CLUSTER_TIER.to_owned());

        let mut feed = Feed::default();
        let online = async {
            let identity = self.api.enroll(&csr).await?;
            identity.verify(&state.key, ip, &identity.mesh_ca_pem)?;
            let (snapshot, plan) = feed.read(&self.api).await?;
            Ok((identity, snapshot, plan))
        }
        .await;
        let (installed, snapshot, plan) = match online {
            Ok((identity, mut snapshot, mut plan)) => {
                // Local bind or mapping failures must not lose verified revocations.
                state.write("snapshot.json", &serde_json::to_vec(&snapshot)?)?;
                let lifetime = identity.verify(&state.key, ip, &snapshot.mesh_ca);
                let mode =
                    kixel_control::startup_transition(true, true, false, false, lifetime.is_ok());
                let installed = match (mode, lifetime) {
                    (1, Ok(lifetime)) => Installed {
                        identity,
                        ip,
                        delay: lifetime / 2,
                    },
                    (2, Err(_)) => {
                        rejoin(&self.api, &state, &mut feed, &mut snapshot, &mut plan).await?
                    }
                    _ => anyhow::bail!("invalid control startup transition"),
                };
                (installed, snapshot, plan)
            }
            Err(error) => {
                feed.recover(error, Phase::Startup)?;
                let snapshot: Snapshot = state
                    .read("snapshot.json")
                    .context("no valid control snapshot and no cached mesh policy")?;
                let plan = snapshot
                    .plan(&self.api.id)
                    .context("invalid cached mesh policy")?;
                let identity = state.cached().context("no cached mesh identity")?;
                identity.verify(&state.key, ip, &snapshot.mesh_ca)?;
                anyhow::ensure!(
                    kixel_control::startup_transition(false, false, true, true, true) == 3,
                    "invalid cached startup transition"
                );
                (
                    Installed {
                        identity,
                        ip,
                        delay: Duration::ZERO,
                    },
                    snapshot,
                    plan,
                )
            }
        };
        if !snapshot.kixel && (!node.proxy.expose.is_empty() || !node.proxy.dial.is_empty()) {
            anyhow::bail!("--expose and --dial require tunnels, but control sent kixel: false");
        }
        anyhow::ensure!(
            state.advertised()? == installed.ip,
            "LAN address changed during startup"
        );
        state.publish(&installed.identity)?;
        serve(&self.api, &state, node, snapshot, plan, feed, installed).await
    }
}

struct Installed {
    identity: Identity,
    ip: IpAddr,
    delay: Duration,
}

// The issuer changed between enrollment and the first snapshot. Follow
// revocations while rejoining, even if the issuer changes again.
async fn rejoin(
    api: &Api,
    state: &State,
    feed: &mut Feed,
    snapshot: &mut Snapshot,
    plan: &mut snapshot::Plan,
) -> Result<Installed> {
    tracing::warn!("mesh CA changed during enrollment, requesting a new certificate");
    let (roots, mut current) = watch::channel(snapshot.mesh_ca.clone());
    let mut joining = std::pin::pin!(replacement(
        api,
        state,
        &mut current,
        Phase::Startup,
        Some(api::backoff(None))
    ));
    loop {
        tokio::select! {
            result = &mut joining => return result,
            event = feed.next(api, Phase::Startup) => {
                (*snapshot, *plan) = event?;
                state.write("snapshot.json", &serde_json::to_vec(snapshot)?)?;
                roots.send_replace(snapshot.mesh_ca.clone());
            }
        }
    }
}

async fn replacement(
    api: &Api,
    state: &State,
    roots: &mut watch::Receiver<String>,
    phase: Phase,
    mut retry: Option<Duration>,
) -> Result<Installed> {
    loop {
        if let Some(delay) = retry {
            tokio::time::sleep(delay).await;
        }
        let ip = loop {
            match state.advertised() {
                Ok(ip) => break ip,
                Err(error) if matches!(phase, Phase::Running) => {
                    tracing::warn!(%error, "keeping current mesh identity during LAN change");
                    tokio::time::sleep(state.detector.interval()).await;
                }
                Err(error) => return Err(error),
            }
        };
        let csr = state.csr(ip)?;
        let result = api.enroll(&csr).await.and_then(|identity| {
            identity.verify(&state.key, ip, &identity.mesh_ca_pem)?;
            // The CA can change while the CSR is in flight.
            let lifetime = identity.verify(&state.key, ip, &roots.borrow_and_update())?;

            Ok(Installed {
                identity,
                ip,
                delay: lifetime / 2,
            })
        });
        match result {
            Ok(verified) => {
                // DHCP may have moved again while the CSR was in flight.
                if state.advertised().is_ok_and(|current| current == ip) {
                    return Ok(verified);
                }
                if matches!(phase, Phase::Startup) {
                    anyhow::bail!("LAN address changed during enrollment");
                }
                tracing::warn!(
                    "LAN address changed during enrollment, keeping current mesh identity"
                );
                retry = Some(api::backoff(retry));
            }
            Err(error) => {
                let delay = api::backoff(retry);
                phase.retry(error, delay, "mesh certificate renewal")?;
                retry = Some(delay);
            }
        }
    }
}

async fn renew(
    api: &Api,
    state: &State,
    mut roots: watch::Receiver<String>,
    mut installed: Installed,
) -> Result<std::convert::Infallible> {
    loop {
        let mut timer = std::pin::pin!(tokio::time::sleep(installed.delay));
        let period = state.detector.interval();
        let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = &mut timer, if kixel_control::renewal_due(true, false, false) => break,
                _ = poll.tick(), if state.bind.ip().is_unspecified() => {
                    match state.advertised() {
                        Ok(ip) if kixel_control::renewal_due(false, false, ip != installed.ip) => break,
                        Ok(_) => (),
                        Err(error) => tracing::warn!(%error, "keeping current mesh identity during LAN change"),
                    }
                }
                changed = roots.changed() => {
                    changed?;
                    let ca_changed = installed.identity.verify(
                        &state.key,
                        installed.ip,
                        &roots.borrow_and_update(),
                    ).is_err();
                    if kixel_control::renewal_due(false, ca_changed, false) {
                        break;
                    }
                }
            }
        }
        installed = replacement(api, state, &mut roots, Phase::Running, None).await?;
        state.publish(&installed.identity)?;
    }
}

async fn serve(
    api: &Api,
    state: &State,
    mut node: NodeConfig,
    mut snapshot: Snapshot,
    mut plan: snapshot::Plan,
    mut feed: Feed,
    installed: Installed,
) -> Result<()> {
    // Own signals across generations so SIGTERM during a rebuild cannot
    // be mistaken for completion of the old relay's drain.
    let mut signals = moq_relay::shutdown::Signals::new()?;
    let (roots, current) = watch::channel(snapshot.mesh_ca.clone());
    let mut renewal = std::pin::pin!(renew(api, state, current, installed));
    // A generation owns its relay, admissions and dial handles. Rebuild only
    // when the relay's construction-time tunnel switch changes.
    loop {
        if signals.pending() {
            return Ok(());
        }
        let enabled = snapshot.kixel;
        node.relay.kixel.enabled = Some(enabled);
        state.write("ca.pem", snapshot.mesh_ca.as_bytes())?;
        let registry = report::registry();
        let relay = moq_relay::Relay::builder(node.relay.clone())
            .with_stats(registry.clone())
            .load()
            .await?
            .with_signals(false);
        let shutdown = relay.shutdown().clone();
        let cluster = relay.cluster().clone();
        let trigger = relay.shutdown_trigger().clone();
        let proxies = if enabled {
            crate::spawn_proxies(&node.proxy, &relay).await?
        } else {
            if !node.proxy.expose.is_empty() || !node.proxy.dial.is_empty() {
                tracing::warn!("closing local proxies because control sent kixel: false");
            }
            Default::default()
        };
        let reporter = report::Reporter::new(cluster.origin.clone(), registry);
        reporter.replace(&plan.reports)?;
        let mut reporting = std::pin::pin!(reporter.clone().run());
        let mut dials = Dials::default();
        #[cfg(test)]
        let public = relay.quic_addr().unwrap();
        #[cfg(test)]
        let bound = proxies.bound.clone();
        node.policy.replace(dials.apply(&cluster, plan)?);
        let mut draining = shutdown.clone();
        let running = crate::run_node(relay, node.policy.clone(), proxies);
        let mut running = std::pin::pin!(async {
            let mut running = std::pin::pin!(running);
            tokio::select! {
                result = &mut running => return result,
                // No other route serves a report, so an open dashboard would
                // hold its uplink for the whole drain.
                () = draining.started() => reporter.retire(),
            }
            running.await
        });
        let mut rebuild = None;
        let updates = async {
            loop {
                #[cfg(test)]
                if rebuild.is_none()
                    && let Some(tx) = &api.observed
                {
                    let _ = tx.send(test::Observed {
                        cluster: cluster.clone(),
                        trigger: trigger.clone(),
                        shutdown: shutdown.clone(),
                        public,
                        bound: bound.clone(),
                    });
                }
                let (incoming, next_plan) = feed.next(api, Phase::Running).await?;
                // A valid CA withdrawal takes effect even if it invalidates
                // our own certificate. Wake renewal on the new trust bundle.
                if *roots.borrow() != incoming.mesh_ca {
                    roots.send_replace(incoming.mesh_ca.clone());
                }
                let withdrawn = rebuild.is_some()
                    && cluster.peers().snapshot().peers.is_empty();
                let transition = kixel_control::generation_transition(
                    incoming.kixel != enabled,
                    rebuild.is_some(),
                    withdrawn,
                );
                if transition != 1 {
                    state.write("snapshot.json", &serde_json::to_vec(&incoming)?)?;
                    node.policy.replace(next_plan.draining_rules());
                    if transition == 2 {
                        // The relay freezes its dial set at GOAWAY. Wait
                        // for mesh to process the dial withdrawals first.
                        dials = Dials::default();
                        let mut peers = cluster.peers();
                        while let Some(current) = peers.changed().await {
                            if current.peers.is_empty() {
                                break;
                            }
                        }
                        trigger.start();
                    } else if transition == 4 {
                        trigger.start();
                    }
                    // Continue consuming complete snapshots during drain.
                    // Only the next generation can admit or dial peers.
                    rebuild = Some((incoming, next_plan));
                    continue;
                }
                reporter.replace(&next_plan.reports)?;
                let rules = dials.apply(&cluster, next_plan)?;
                node.policy.replace(rules);
                state.write("snapshot.json", &serde_json::to_vec(&incoming)?)?;
                if incoming.mesh_ca != snapshot.mesh_ca {
                    state.write("ca.pem", incoming.mesh_ca.as_bytes())?;
                }
                snapshot = incoming;
            }
        };
        let stop: Option<Result<()>> = tokio::select! {
            biased;
            () = signals.recv() => Some(Ok(())),
            result = &mut running => { result?; None },
            result = &mut renewal => Some(result.map(|never| match never {})),
            result = &mut reporting => Some(result.map(|never| match never {})),
            result = updates => Some(result),
        };
        if let Some(result) = stop {
            // Join listeners before the supervisor can restart on the same
            // address. As in Relay::run, a second signal cuts the drain short.
            trigger.start();
            tokio::select! {
                stopped = &mut running => stopped?,
                () = signals.recv() => (),
            }
            return result;
        }
        let Some(change) = rebuild else {
            return Ok(());
        };
        (snapshot, plan) = change;
    }
}
