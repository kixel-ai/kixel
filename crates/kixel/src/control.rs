//! The control plane issues credentials and complete policy snapshots. All
//! sessions, private keys and forwarding state stay on this node.
mod api;
mod identity;
mod snapshot;
#[cfg(test)]
mod test;

use crate::NodeConfig;
use anyhow::{Context, Result, ensure};
use api::{Api, Stream};
use base64::Engine;
use identity::{Identity, State};
pub(crate) use snapshot::Rules;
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
        // Preserve verified revocations even when local proxy configuration
        // prevents starting this generation.
        state.write("snapshot.json", &serde_json::to_vec(&snapshot)?)?;
        ensure!(
            snapshot.kixel || (node.proxy.expose.is_empty() && node.proxy.dial.is_empty()),
            "--expose and --dial require tunnels, but control sent kixel: false"
        );
        install(&state, &identity)?;
        let delay = if stream.is_some() {
            lifetime / 2
        } else {
            Duration::ZERO
        };
        tokio::select! {
            result = renew(&self.api, &state, delay) => result,
            result = serve(&self.api, &state, node, snapshot, plan, stream) => result,
        }
    }
}

fn install(state: &State, identity: &Identity) -> Result<()> {
    state.write("identity.json", &serde_json::to_vec(identity)?)?;
    state.write("leaf.pem", identity.cert_pem.as_bytes())
}

async fn renew(api: &Api, state: &State, mut delay: Duration) -> Result<()> {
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
) -> Result<()> {
    // A generation owns its relay, admissions and dial handles. Rebuild only
    // when the relay's construction-time tunnel switch changes.
    loop {
        let enabled = snapshot.kixel;
        node.relay.kixel.enabled = Some(enabled);
        node.relay.drain_timeout = Some(Duration::ZERO.into());
        state.write("ca.pem", snapshot.mesh_ca.as_bytes())?;
        let mut relay = moq_relay::Relay::load(node.relay.clone()).await?;
        let cluster = relay.cluster().clone();
        let trigger = relay.shutdown_trigger().clone();
        let mut admissions = relay.admissions().context("missing embedded admissions")?;
        let mut proxies = if enabled {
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
        let mut running = std::pin::pin!(relay.run());
        loop {
            let rules = dials.apply(&cluster, plan)?;
            let deadlines = rules.deadlines.clone();
            node.policy.replace(rules);
            #[cfg(test)]
            if let Some(tx) = &api.observed {
                let _ = tx.send(test::Observed {
                    cluster: cluster.clone(),
                    trigger: trigger.clone(),
                    public,
                    bound: proxies.bound.clone(),
                });
            }
            let mut update = std::pin::pin!(next(api, &mut stream));
            let incoming = loop {
                tokio::select! {
                    result = &mut running => return result,
                    result = &mut update => break result?,
                    Some(admission) = admissions.next() => node.policy.respond(admission, &deadlines),
                }
            };
            plan = incoming.plan(&api.id)?;
            state.write("snapshot.json", &serde_json::to_vec(&incoming)?)?;
            if incoming.kixel != enabled {
                snapshot = incoming;
                trigger.start();
                proxies.tasks.shutdown().await;
                running.await?;
                break;
            }
            if incoming.mesh_ca != snapshot.mesh_ca {
                state.write("ca.pem", incoming.mesh_ca.as_bytes())?;
            }
            snapshot = incoming;
        }
    }
}
