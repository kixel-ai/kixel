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
use kio::clock::Wall;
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
                plan.save(&state, &snapshot, &node.relay.connect)?;
                let active_ca = plan.mesh_ca.as_deref().unwrap_or("");
                let installed = match identity.verify(&state.key, ip, active_ca) {
                    Ok(lifetime) => Installed::after(identity, ip, lifetime / 2),
                    Err(_) => {
                        rejoin(
                            &self.api,
                            &state,
                            &node.relay.connect,
                            &mut feed,
                            &mut snapshot,
                            &mut plan,
                        )
                        .await?
                    }
                };
                (installed, snapshot, plan)
            }
            Err(error) => {
                feed.recover(error, Phase::Startup)?;
                let snapshot: Snapshot = state
                    .read("snapshot.json")
                    .context("no valid control snapshot and no cached mesh policy")?;
                let plan = snapshot
                    .offline(&self.api.id, &node.relay.connect)
                    .context("invalid cached mesh policy")?;
                let identity = state.cached().context("no cached mesh identity")?;
                let active_ca = plan.mesh_ca.as_deref().unwrap_or("");
                identity.verify(&state.key, ip, active_ca)?;
                (
                    Installed::after(identity, ip, api::backoff(None)),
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
    renew_at: Wall,
}

impl Installed {
    fn after(identity: Identity, ip: IpAddr, delay: Duration) -> Self {
        Self {
            identity,
            ip,
            delay,
            renew_at: Wall::now().saturating_add(delay),
        }
    }
}

// The issuer changed between enrollment and the first snapshot. Follow
// revocations while rejoining, even if the issuer changes again.
async fn rejoin(
    api: &Api,
    state: &State,
    connect: &moq_tokio::connect::Config,
    feed: &mut Feed,
    snapshot: &mut Snapshot,
    plan: &mut snapshot::Plan,
) -> Result<Installed> {
    tracing::warn!("mesh CA changed during enrollment, requesting a new certificate");
    let (roots, mut current) = watch::channel(plan.mesh_ca.clone().unwrap_or_default());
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
                plan.save(state, snapshot, connect)?;
                roots.send_replace(plan.mesh_ca.clone().unwrap_or_default());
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

            Ok(Installed::after(identity, ip, lifetime / 2))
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
        if Wall::now() < installed.renew_at {
            let mut timer = std::pin::pin!(tokio::time::sleep(installed.delay));
            let period = state.detector.interval();
            let mut poll = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    () = &mut timer => break,
                    _ = poll.tick() => {
                        // Monotonic sleeps pause during OS suspend; check the
                        // wall-clock renewal deadline on every poll tick.
                        if Wall::now() >= installed.renew_at {
                            break;
                        }
                        if state.bind.ip().is_unspecified() {
                            match state.advertised() {
                                Ok(ip) if ip != installed.ip => break,
                                Ok(_) => (),
                                Err(error) => tracing::warn!(%error, "keeping current mesh identity during LAN change"),
                            }
                        }
                    }
                    changed = roots.changed() => {
                        changed?;
                        if Wall::now() >= installed.renew_at
                            || installed.identity.verify(&state.key, installed.ip, &roots.borrow_and_update()).is_err()
                        {
                            break;
                        }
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
    node: NodeConfig,
    mut snapshot: Snapshot,
    mut plan: snapshot::Plan,
    mut feed: Feed,
    installed: Installed,
) -> Result<()> {
    // Own signals across generations so SIGTERM during a rebuild cannot
    // be mistaken for completion of the old relay's drain.
    let mut signals = moq_relay::shutdown::Signals::new()?;
    let (roots, current) = watch::channel(plan.mesh_ca.clone().unwrap_or_default());
    let mut renewal = std::pin::pin!(renew(api, state, current, installed));
    // A generation owns its relay, admissions and dial handles. Rebuild only
    // when the tunnel switch or availability of mesh trust changes.
    loop {
        if signals.pending() {
            return Ok(());
        }
        let enabled = snapshot.kixel;
        let mut config = node.relay.clone();
        config.kixel.enabled = Some(enabled);
        let mut active_ca = plan.mesh_ca.clone();
        state.write(
            "ca.pem",
            active_ca.as_deref().unwrap_or_default().as_bytes(),
        )?;
        if active_ca.is_none() {
            // An empty file alone would leave the TLS watcher using its last
            // valid roots. Serve public clients without mesh TLS or any dials.
            config.cluster.listen = Default::default();
            config.connect.tls.root.clear();
            config.connect.tls.cert = None;
            config.connect.tls.key = None;
            if !config.listen.config.is_enabled() {
                config.listen.config.reset.secret = None;
                config.listen.config.timeout = None;
                config.listen.config.version.clear();
            }
        }
        let registry = report::registry();
        let (builder, cluster_trigger) = crate::build_relay(config);
        let relay = builder
            .with_stats(registry.clone())
            .with_connect_reload(state.reload.clone())
            .load()
            .await?
            .with_signals(false);
        #[cfg(test)]
        let shutdown = relay.shutdown().clone();
        let cluster = relay.cluster().clone();
        let trigger = relay.shutdown_trigger().clone();
        let accepted_left = relay.accepted_left();
        let proxies = if enabled {
            crate::spawn_proxies(&node.proxy, &relay).await?
        } else {
            if !node.proxy.expose.is_empty() || !node.proxy.dial.is_empty() {
                tracing::warn!("closing local proxies because control sent kixel: false");
            }
            Default::default()
        };
        let reporter = report::Reporter::new(cluster.origin.clone(), registry);
        reporter.replace(&plan.reports);
        let mut dials = Dials::default();
        #[cfg(test)]
        let public = relay.quic_addr();
        #[cfg(test)]
        let tcp = relay.tcp_addr();
        #[cfg(test)]
        let cluster_addr = relay.cluster_addr();
        #[cfg(test)]
        let bound = proxies.bound.clone();
        let plan_now = plan.now;
        node.policy
            .replace_at(dials.apply(&cluster, plan).await?, plan_now);
        let running = crate::run_node(relay, cluster_trigger.clone(), node.policy.clone(), proxies);
        let mut running = std::pin::pin!(async {
            let mut running = std::pin::pin!(running);
            let mut reporting = std::pin::pin!(reporter.clone().run(accepted_left));
            tokio::select! {
                result = &mut running => return result,
                // Wait for accepted sessions to leave, flush final totals and
                // finish report tracks cleanly while holding DrainGuard.
                () = &mut reporting => {}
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
                        reporter: reporter.clone(),
                        roots: roots.subscribe(),
                        trigger: trigger.clone(),
                        shutdown: shutdown.clone(),
                        public,
                        tcp,
                        cluster_addr,
                        bound: bound.clone(),
                    });
                }
                // Poll renewal between snapshots. During a dial withdrawal the
                // files can already reflect new roots while the watch still
                // contains the previous ones. Never publish a CSR in that gap.
                let (incoming, next_plan) = tokio::select! {
                    result = &mut renewal => return result.map(|never| match never {}),
                    event = feed.next(api, Phase::Running) => event?,
                };
                let next_ca = next_plan.mesh_ca.clone();
                let next_roots = next_ca.clone().unwrap_or_default();
                let trust_changed = next_ca.is_some() != active_ca.is_some();
                let saved = next_plan
                    .save(state, &incoming, &node.relay.connect)
                    .and_then(|()| {
                        if next_ca != active_ca {
                            state.write("ca.pem", next_roots.as_bytes())?;
                            if next_ca.is_some() {
                                // Synchronize dial TLS before allowing a new handshake.
                                state.reload.reload();
                            }
                            active_ca = next_ca;
                        }
                        Ok(())
                    });
                // On storage failure, fail closed before GOAWAY freezes the old
                // dial set. Never let renewal see roots we failed to persist.
                if saved.is_err() || rebuild.is_some() || incoming.kixel != enabled || trust_changed
                {
                    node.policy
                        .replace_at(next_plan.draining_rules(), next_plan.now);
                    if rebuild.is_none() {
                        // The relay freezes its dial set at GOAWAY. Wait
                        // for mesh to process the dial withdrawals first.
                        dials = Dials::default();
                        let mut peers = cluster.peers();
                        while let Some(current) = peers.changed().await {
                            if current.peers.is_empty() {
                                break;
                            }
                        }
                    }
                    saved?;
                    if rebuild.is_none() {
                        trigger.start();
                    }
                    if *roots.borrow() != next_roots {
                        roots.send_replace(next_roots);
                    }
                    // Continue consuming complete snapshots during drain.
                    // Only the next generation can admit or dial peers.
                    rebuild = Some((incoming, next_plan));
                    continue;
                }
                reporter.replace(&next_plan.reports);
                let next_now = next_plan.now;
                let rules = dials.apply(&cluster, next_plan).await?;
                node.policy.replace_at(rules, next_now);
                // Notify renewal only after snapshot.json and ca.pem are durable
                // on disk and dials.apply succeeded, so renewal cannot publish a
                // new-CA leaf.pem ahead of the matching snapshot.json.
                if *roots.borrow() != next_roots {
                    roots.send_replace(next_roots);
                }
                snapshot = incoming;
            }
        };
        let stop: Option<Result<()>> = tokio::select! {
            biased;
            () = signals.recv() => Some(Ok(())),
            result = &mut running => { result?; None },
            result = updates => Some(result),
        };
        if let Some(result) = stop {
            // Join listeners before the supervisor can restart on the same
            // address. As in Relay::run, a second signal cuts the drain short.
            trigger.start();
            if result.is_err() {
                cluster_trigger.start();
            }
            tokio::select! {
                stopped = &mut running => stopped?,
                () = signals.recv() => {
                    cluster_trigger.start();
                }
            }
            return result;
        }
        let Some(change) = rebuild else {
            return Ok(());
        };
        (snapshot, plan) = change;
    }
}
