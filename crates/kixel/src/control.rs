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
        if !snapshot.kixel && (!node.proxy.expose.is_empty() || !node.proxy.dial.is_empty()) {
            // Preserve revocations even when local mappings forbid startup.
            state.write("snapshot.json", &serde_json::to_vec(&snapshot)?)?;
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
    let mut renewal = std::pin::pin!(renew(api, state, delay));
    // A generation owns its relay, admissions and dial handles. Rebuild only
    // when the relay's construction-time tunnel switch changes.
    loop {
        let enabled = snapshot.kixel;
        node.relay.kixel.enabled = Some(enabled);
        state.write("ca.pem", snapshot.mesh_ca.as_bytes())?;
        let relay = moq_relay::Relay::load(node.relay.clone()).await?;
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
        // Cluster::connect validates relay-specific restrictions. Never
        // replace the offline policy with a target it refused.
        node.policy.replace(dials.apply(&cluster, plan)?);
        state.write("snapshot.json", &serde_json::to_vec(&snapshot)?)?;
        let mut running = std::pin::pin!(crate::run_node(relay, node.policy.clone(), proxies));
        let updates = async {
            loop {
                #[cfg(test)]
                if let Some(tx) = &api.observed {
                    let _ = tx.send(test::Observed {
                        cluster: cluster.clone(),
                        trigger: trigger.clone(),
                        public,
                        bound: bound.clone(),
                    });
                }
                let incoming = next(api, &mut stream).await?;
                let next_plan = incoming.plan(&api.id)?;
                if incoming.kixel != enabled {
                    // Enforce withdrawals before the normal GOAWAY window.
                    node.policy.replace(next_plan.rules.clone());
                    state.write("snapshot.json", &serde_json::to_vec(&incoming)?)?;
                    break Ok::<_, anyhow::Error>((incoming, next_plan));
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
        let change = tokio::select! {
            result = &mut running => return result,
            result = &mut renewal => result.map(|never| match never {}),
            result = updates => result,
        };
        // Even a fatal control error must join the relay and its listeners
        // before the supervisor can restart the node on the same address.
        drop(dials);
        trigger.start();
        running.await?;
        (snapshot, plan) = change?;
    }
}
