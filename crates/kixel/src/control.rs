//! The control plane issues credentials and complete policy snapshots. All
//! sessions, private keys and forwarding state stay on this node.
mod api;
mod identity;
mod snapshot;
#[cfg(test)]
mod test;

use crate::NodeConfig;
use anyhow::{Context, Result};
use api::{Api, Stream};
use base64::Engine;
use identity::{Identity, State};
use snapshot::{Dials, Snapshot};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) struct Control {
    api: Api,
    dir: PathBuf,
}

impl Control {
    pub fn new(url: &str, token_file: Option<&Path>) -> Result<Self> {
        let token = match token_file {
            Some(file) => crate::config::read_token(file)?,
            None => std::env::var("KIXEL_CONTROL_TOKEN")
                .context("--control needs --control-token-file or KIXEL_CONTROL_TOKEN")?,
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
        let state = State::open(self.dir, bind)?;
        let csr = state.csr()?;
        state.configure(&mut node.relay);

        let online = async {
            let identity = self.api.enroll(&csr).await?;
            identity.verify(&state.key, bind.ip(), &identity.mesh_ca_pem)?;
            let mut stream = self.api.connect().await?;
            let snapshot = stream.next().await?;
            Ok((identity, snapshot, Some(stream)))
        }
        .await;
        let (identity, snapshot, stream) = match online {
            Ok(online) => online,
            Err(error) if api::unavailable(&error) => {
                tracing::warn!(%error, "starting with cached mesh policy");
                (
                    state
                        .read("identity.json")
                        .context("no cached mesh identity")?,
                    state
                        .read("snapshot.json")
                        .context("no cached mesh policy")?,
                    None,
                )
            }
            Err(error) => return Err(error),
        };
        let lifetime = identity.verify(&state.key, bind.ip(), &snapshot.mesh_ca)?;
        let plan = snapshot.plan(&self.api.id)?;
        // Local bind or mapping failures must not lose verified revocations.
        state.write("snapshot.json", &serde_json::to_vec(&snapshot)?)?;
        if !snapshot.kixel && (!node.proxy.expose.is_empty() || !node.proxy.dial.is_empty()) {
            anyhow::bail!("--expose and --dial require tunnels, but control sent kixel: false");
        }
        install(&state, &identity)?;
        let delay = if stream.is_some() {
            lifetime / 2
        } else {
            Duration::ZERO
        };
        serve(&self.api, &state, node, snapshot, plan, stream, delay).await
    }
}

fn install(state: &State, identity: &Identity) -> Result<()> {
    state.write("identity.json", &serde_json::to_vec(identity)?)?;
    state.write("leaf.pem", identity.cert_pem.as_bytes())
}

async fn renew(api: &Api, state: &State, mut delay: Duration) -> Result<std::convert::Infallible> {
    loop {
        tokio::time::sleep(delay).await;
        match api.enroll(&state.csr()?).await {
            Ok(identity) => {
                delay = identity.verify(&state.key, state.addr.ip(), &identity.mesh_ca_pem)? / 2;
                install(state, &identity)?;
            }
            Err(error) => {
                api::reconnect(error).await?;
                delay = Duration::ZERO;
            }
        }
    }
}

async fn next(api: &Api, stream: &mut Option<Stream>) -> Result<Snapshot> {
    loop {
        if stream.is_none() {
            match api.connect().await {
                Ok(new) => *stream = Some(new),
                Err(error) => {
                    api::reconnect(error).await?;
                    continue;
                }
            }
        }
        match stream.as_mut().unwrap().next().await {
            Ok(snapshot) => return Ok(snapshot),
            Err(error) => {
                *stream = None;
                api::reconnect(error).await?;
            }
        }
    }
}

async fn serve(
    api: &Api,
    state: &State,
    mut node: NodeConfig,
    mut snapshot: Snapshot,
    mut plan: snapshot::Plan,
    mut stream: Option<Stream>,
    delay: Duration,
) -> Result<()> {
    // Own signals across generations so SIGTERM during a rebuild cannot
    // be mistaken for completion of the old relay's drain.
    let mut signals = moq_relay::shutdown::Signals::new()?;
    let mut renewal = std::pin::pin!(renew(api, state, delay));
    // A generation owns its relay, admissions and dial handles. Rebuild only
    // when the relay's construction-time tunnel switch changes.
    loop {
        if signals.pending() {
            return Ok(());
        }
        let enabled = snapshot.kixel;
        node.relay.kixel.enabled = Some(enabled);
        state.write("ca.pem", snapshot.mesh_ca.as_bytes())?;
        let relay = moq_relay::Relay::load(node.relay.clone())
            .await?
            .with_signals(false);
        #[cfg(test)]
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
        let mut dials = Dials::default();
        #[cfg(test)]
        let public = relay.quic_addr().unwrap();
        #[cfg(test)]
        let bound = proxies.bound.clone();
        node.policy.replace(dials.apply(&cluster, plan)?);
        let mut running = std::pin::pin!(crate::run_node(relay, node.policy.clone(), proxies));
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
                let incoming = next(api, &mut stream).await?;
                let next_plan = incoming.plan(&api.id)?;
                if rebuild.is_some() || incoming.kixel != enabled {
                    state.write("snapshot.json", &serde_json::to_vec(&incoming)?)?;
                    if rebuild.is_none() {
                        // The relay freezes its dial set at GOAWAY. First
                        // revoke all inbound leases, refuse new admissions
                        // and wait for mesh to process the dial withdrawals.
                        node.policy.replace(Default::default());
                        dials = Dials::default();
                        let mut peers = cluster.peers();
                        while let Some(current) = peers.changed().await {
                            if current.peers.is_empty() {
                                break;
                            }
                        }
                        trigger.start();
                    }
                    // Continue consuming complete snapshots during drain.
                    // Only the next generation can admit or dial again.
                    rebuild = Some((incoming, next_plan));
                    continue;
                }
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
