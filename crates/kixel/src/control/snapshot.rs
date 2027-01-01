//! Compile a complete control event before exposing any of its grants.
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use kio::clock::Wall;
use moq_net::Prefixes;
use moq_relay::cluster::{Cluster, Dial, Peer};
use serde::{Deserialize, Serialize};

use super::identity;
use crate::{
    LOCAL_COST, UPSTREAM_COST,
    config::{ensure_secure_url, normalize_hash, token_root},
    policy::PeerAdmission,
};

#[derive(Deserialize, Serialize)]
pub(super) struct Snapshot {
    pub id: String,
    pub mesh_ca: String,
    pub kixel: bool,
    auth_keys: Vec<moq_auth::Jwk>,
    upstreams: Vec<Upstream>,
    peers: Vec<Local>,
    revoked_certs: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Upstream {
    token: String,
    #[serde(flatten)]
    link: Link,
}

#[derive(Deserialize, Serialize)]
struct Local {
    id: String,
    cert_hashes: Vec<Certificate>,
    #[serde(flatten)]
    link: Link,
}

#[derive(Deserialize, Serialize)]
struct Certificate {
    hash: String,
    expires: u64,
}

#[derive(Deserialize, Serialize)]
struct Link {
    url: String,
    root: String,
    dial: Prefixes,
    accept: Prefixes,
    #[serde(default)]
    push: Prefixes,
    #[serde(default)]
    listen: Prefixes,
}

impl Link {
    fn peer(&self, enabled: bool, urls: &mut BTreeSet<String>) -> Result<Peer> {
        ensure_secure_url(&self.url)?;
        let url = url::Url::parse(&self.url)?;
        ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "unexpected control peer URL parameters"
        );
        ensure!(
            urls.insert(url.as_str().trim_end_matches('/').to_owned()),
            "duplicate control URL"
        );
        moq_net::Path::new(&self.root)?;
        let mut peer = Peer::new(&self.url).with_root(&self.root);
        if enabled {
            peer = peer
                .with_dial(self.dial.clone())
                .with_accept(self.accept.clone())
                .with_push(self.push.clone())
                .with_listen(self.listen.clone());
        } else if [&self.dial, &self.accept, &self.push, &self.listen]
            .iter()
            .any(|s| !s.is_empty())
        {
            tracing::warn!(url = %url, "ignoring tunnel and push scopes because control sent kixel: false");
        }
        Ok(peer)
    }
}

pub(crate) struct Rules {
    pub keys: moq_auth::VerifyingSet,
    pub peers: Vec<PeerAdmission>,
    pub revoked: BTreeSet<String>,
    pub deadlines: BTreeMap<String, Wall>,
    pub kixel: bool,
}

pub(super) struct Plan {
    pub rules: Rules,
    dials: Vec<(Peer, Option<String>)>,
}

impl Snapshot {
    pub fn plan(&self, id: &str) -> Result<Plan> {
        ensure!(self.id == id, "snapshot belongs to another node");
        identity::roots(&self.mesh_ca)?;
        let keys = self
            .auth_keys
            .iter()
            .map(|key| key.public()?.into_verifying())
            .collect::<moq_auth::Result<Vec<_>>>()?;
        let keys = moq_auth::VerifyingSet::new(keys)?;
        let revoked: BTreeSet<_> = self
            .revoked_certs
            .iter()
            .map(|hash| normalize_hash(hash))
            .collect::<Result<_>>()?;
        let mut deadlines = BTreeMap::new();
        let mut urls = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut peers = vec![];
        let mut dials = vec![];
        for upstream in &self.upstreams {
            token_root(&upstream.token)?;
            dials.push((
                upstream
                    .link
                    .peer(self.kixel, &mut urls)?
                    .with_cost(UPSTREAM_COST)
                    .with_upstream(true)
                    .with_token(&upstream.token),
                None,
            ));
        }
        let now = Wall::now();
        for local in &self.peers {
            ensure!(
                !local.id.is_empty() && local.id != self.id && ids.insert(&local.id),
                "invalid or repeated peer id"
            );
            let link = &local.link;
            let target = link.peer(self.kixel, &mut urls)?.with_cost(LOCAL_COST);
            let url = url::Url::parse(&link.url)?;
            let ip = url
                .host_str()
                .context("missing local peer host")?
                .trim_matches(['[', ']'])
                .parse()?;
            ensure!(identity::private(ip), "local peer needs a private IP");
            let mut cert_hashes = BTreeSet::new();
            for cert in &local.cert_hashes {
                let hash = normalize_hash(&cert.hash)?;
                let expires = Wall::UNIX_EPOCH
                    .checked_add(Duration::from_secs(cert.expires))
                    .context("invalid certificate deadline")?;
                if expires > now && !revoked.contains(&hash) {
                    ensure!(
                        deadlines.insert(hash.clone(), expires).is_none(),
                        "ambiguous peer certificate"
                    );
                    cert_hashes.insert(hash);
                }
            }
            if cert_hashes.is_empty() {
                continue;
            }
            dials.push((
                target.with_fingerprints(&cert_hashes),
                Some(local.id.clone()),
            ));
            let scope = |value: &Prefixes| {
                if self.kixel {
                    value.clone()
                } else {
                    Prefixes::new()
                }
            };
            peers.push(PeerAdmission {
                id: local.id.clone(),
                root: Some(link.root.clone()),
                cert_hashes,
                publish: Prefixes::all(),
                subscribe: Prefixes::all(),
                push: scope(&link.push),
                listen: scope(&link.listen),
                dial: scope(&link.dial),
                accept: scope(&link.accept),
            });
        }
        Ok(Plan {
            rules: Rules {
                keys,
                peers,
                revoked,
                deadlines,
                kixel: self.kixel,
            },
            dials,
        })
    }
}

#[derive(Default)]
pub(super) struct Dials(BTreeMap<String, Registration>);

struct Registration {
    target: Peer,
    handle: Dial,
    id: Option<String>,
    allowed: BTreeMap<String, Wall>,
    // Only the pins present when we first observed each live session could
    // have authenticated it. This bounds history even across many renewals.
    sessions: BTreeMap<(u64, u64), BTreeMap<String, Wall>>,
}

impl Dials {
    pub fn apply(&mut self, cluster: &Cluster, plan: Plan) -> Result<Rules> {
        let live = cluster.peers().snapshot();
        let live: BTreeMap<_, _> = live
            .peers
            .iter()
            .map(|peer| (peer.url.trim_end_matches('/'), peer))
            .collect();
        let mut next = BTreeMap::new();
        let rules = plan.rules;
        let now = Wall::now();
        for (mut target, id) in plan.dials {
            let url = url::Url::parse(target.url())?;
            let key = url.as_str().trim_end_matches('/');
            let mut old = self.0.remove(key);
            let allowed: BTreeMap<_, _> = target
                .fingerprints()
                .unwrap_or_default()
                .iter()
                .map(|hash| (hash.clone(), rules.deadlines[hash]))
                .collect();
            let mut sessions = BTreeMap::new();
            if id.is_some()
                && let Some(previous) = old.as_mut().filter(|entry| entry.id == id)
                && let Some(peer) = live.get(key)
            {
                let mut pins: BTreeSet<_> = allowed.keys().cloned().collect();
                for connection in &peer.connections {
                    let owner = (connection.id, peer.reconnects);
                    let mut candidates = previous
                        .sessions
                        .remove(&owner)
                        .unwrap_or_else(|| previous.allowed.clone());
                    // Unlisting a still-valid leaf is a withdrawal. Natural
                    // expiry alone preserves the session, never a new TLS dial.
                    candidates.retain(|hash, end| {
                        !rules.revoked.contains(hash) && (*end <= now || allowed.contains_key(hash))
                    });
                    pins.extend(candidates.keys().cloned());
                    sessions.insert(owner, candidates);
                }
                target = target.with_fingerprints(pins);
            }
            // The newer handle supersedes its predecessor on this running
            // dial. Keep the old registration until its replacement exists.
            let handle = match old {
                Some(entry) if entry.target == target => entry.handle,
                _ => cluster.connect(target.clone())?,
            };
            next.insert(
                key.to_owned(),
                Registration {
                    target,
                    handle,
                    id,
                    allowed,
                    sessions,
                },
            );
        }
        self.0 = next; // dropping every absent handle cancels its dial
        Ok(rules)
    }
}
