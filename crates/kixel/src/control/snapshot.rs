//! Compile a complete control event before exposing any of its grants.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use kio::clock::Wall;
use moq_net::{Path, Prefixes};
use moq_relay::cluster::{Cluster, Dial, Peer};
use serde::{Deserialize, Serialize};

use super::{CLUSTER_TIER, identity, report};
use crate::{
    LOCAL_COST, UPSTREAM_COST,
    config::{ensure_secure_url, normalize_hash, token_root},
    policy::{PeerAdmission, Rules},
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
    #[serde(default)]
    dial: Prefixes,
    #[serde(default)]
    accept: Prefixes,
    #[serde(default)]
    push: Prefixes,
    #[serde(default)]
    listen: Prefixes,
}

impl Link {
    fn peer(&self, enabled: bool, urls: &mut BTreeSet<String>) -> Result<Peer> {
        ensure_secure_url(&self.url)?;
        let mut url = url::Url::parse(&self.url)?;
        let secure = kixel_config::ensure_secure_url(
            url.scheme().as_bytes(),
            url.query().unwrap_or_default().as_bytes(),
            !url.username().is_empty(),
            url.password().is_some(),
        )
        .is_ok();
        let authority = url.has_host() && self.url.contains("://");
        ensure!(
            authority,
            "missing control peer authority"
        );
        // Match the relay's dial identity before checking duplicates and
        // looking up the live connection that owns retained pins.
        let path = format!("/{}", moq_auth::path::normalize(url.path()));
        let no_lan_path = !Cluster::is_lan_path(&path);
        ensure!(
            kixel_control::valid_peer_parts(
                secure,
                authority,
                url.query().is_none() && url.fragment().is_none(),
                no_lan_path,
            ),
            "invalid control peer URL"
        );
        ensure!(no_lan_path, "reserved LAN discovery path");
        url.set_path(&path);
        if let Some(url::Host::Domain(host)) = url.host() {
            url.set_host(Some(&host.to_ascii_lowercase()))?;
        }
        ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "unexpected control peer URL parameters"
        );
        ensure!(
            urls.insert(url.as_str().trim_end_matches('/').to_owned()),
            "duplicate control URL"
        );
        moq_net::Path::new(&self.root)?;
        let mut peer = Peer::new(url.as_str()).with_root(&self.root);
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

pub(super) struct Plan {
    rules: Rules,
    authorities: Arc<BTreeSet<String>>,
    dials: Vec<(Peer, Option<String>)>,
    /// Where the uplinks expect this node's totals.
    pub reports: BTreeSet<Path>,
}

impl Plan {
    // Public clients still authenticate to receive GOAWAY. Neither peer
    // links nor new tunnel grants may start on the retiring generation.
    pub fn draining_rules(&self) -> Rules {
        Rules {
            keys: self.rules.keys.clone(),
            ..Default::default()
        }
    }
}

impl Snapshot {
    pub fn plan(&self, id: &str) -> Result<Plan> {
        ensure!(self.id == id, "snapshot belongs to another node");
        identity::roots(&self.mesh_ca)?;
        let authorities = moq_tokio::tls::Certificates::from_pem(self.mesh_ca.as_bytes())?
            .fingerprints()
            .into_iter()
            .collect();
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
        let mut reports = BTreeSet::new();
        for upstream in &self.upstreams {
            token_root(&upstream.token)?;
            reports.insert(report::path(&upstream.link.root, id)?);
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
            let peer_id_valid = !local.id.is_empty() && local.id != self.id;
            let unique = peer_id_valid && ids.insert(&local.id);
            let link = &local.link;
            let target = link.peer(self.kixel, &mut urls)?.with_cost(LOCAL_COST);
            let url = url::Url::parse(&link.url)?;
            let ip = url
                .host_str()
                .context("missing local peer host")?
                .trim_matches(['[', ']'])
                .parse()?;
            let private_peer = identity::private(ip);
            ensure!(
                peer_id_valid && unique && private_peer,
                "invalid local peer identity or address"
            );
            let mut cert_hashes = BTreeSet::new();
            for cert in &local.cert_hashes {
                let hash = normalize_hash(&cert.hash)?;
                let expires = Wall::UNIX_EPOCH
                    .checked_add(Duration::from_secs(cert.expires))
                    .context("invalid certificate deadline")?;
                if kixel_control::certificate_active(
                    cert.expires,
                    now.saturating_duration_since(Wall::UNIX_EPOCH).as_secs(),
                    revoked.contains(&hash),
                ) {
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
            ensure!(
                kixel_control::admission_gate(
                    self.id == id,
                    peer_id_valid,
                    private_peer,
                    true,
                    unique,
                ),
                "invalid or inactive local peer"
            );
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
            authorities: Arc::new(authorities),
            rules: Rules {
                keys,
                peers,
                revoked,
                deadlines,
                kixel: self.kixel,
                tier: Some(CLUSTER_TIER.to_owned()),
            },
            dials,
            reports,
        })
    }
}

#[derive(Default)]
pub(super) struct Dials(BTreeMap<String, Registration>);

// The panel removes unexpired leaves on issuer revocation. An expired
// leaf is already absent, so remember its possible issuers through rotation.
#[derive(Clone)]
struct Pin {
    expires: Wall,
    authorities: Arc<BTreeSet<String>>,
}

fn active_authorities(
    authorities: &Arc<BTreeSet<String>>,
    revoked: &BTreeSet<String>,
) -> Arc<BTreeSet<String>> {
    if authorities.is_disjoint(revoked) {
        return authorities.clone();
    }
    Arc::new(authorities.difference(revoked).cloned().collect())
}

fn union_authorities(
    previous: &Arc<BTreeSet<String>>,
    current: &Arc<BTreeSet<String>>,
) -> Arc<BTreeSet<String>> {
    if previous.is_subset(current) {
        return current.clone();
    }
    if current.is_subset(previous) {
        return previous.clone();
    }
    Arc::new(previous.union(current).cloned().collect())
}

struct Registration {
    target: Peer,
    handle: Dial,
    id: Option<String>,
    allowed: BTreeMap<String, Pin>,
    // Only the pins present when we first observed each live session could
    // have authenticated it. This bounds history even across many renewals.
    sessions: BTreeMap<(u64, u64), BTreeMap<String, Pin>>,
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
            let authorities = active_authorities(&plan.authorities, &rules.revoked);
            let mut allowed: BTreeMap<_, _> = target
                .fingerprints()
                .unwrap_or_default()
                .iter()
                .map(|hash| {
                    let authorities = old
                        .as_ref()
                        .filter(|entry| entry.id == id)
                        .and_then(|entry| entry.allowed.get(hash))
                        .map(|previous| union_authorities(&previous.authorities, &authorities))
                        .unwrap_or_else(|| authorities.clone());
                    (
                        hash.clone(),
                        Pin {
                            expires: rules.deadlines[hash],
                            authorities,
                        },
                    )
                })
                .collect();
            if id.is_some() {
                let eligible: BTreeSet<_> = allowed
                    .iter()
                    .filter(|(hash, pin)| {
                        kixel_control::pin_transition(
                            true,
                            false,
                            pin.expires
                                .saturating_duration_since(Wall::UNIX_EPOCH)
                                .as_secs(),
                            now.saturating_duration_since(Wall::UNIX_EPOCH).as_secs(),
                            rules.revoked.contains(*hash),
                            pin.authorities.is_empty(),
                        ) != 0
                    })
                    .map(|(hash, _)| hash.clone())
                    .collect();
                target = target.with_fingerprints(&eligible);
                allowed.retain(|hash, _| eligible.contains(hash));
            }
            if id.is_some() && allowed.is_empty() {
                continue;
            }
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
                    candidates.retain(|hash, pin| {
                        if let Some(current) = allowed.get(hash) {
                            if kixel_control::pin_transition(
                                true,
                                false,
                                current
                                    .expires
                                    .saturating_duration_since(Wall::UNIX_EPOCH)
                                    .as_secs(),
                                now.saturating_duration_since(Wall::UNIX_EPOCH).as_secs(),
                                rules.revoked.contains(hash),
                                false,
                            ) == 0
                            {
                                return false;
                            }
                            let authorities =
                                union_authorities(&pin.authorities, &current.authorities);
                            pin.expires = current.expires;
                            pin.authorities = authorities;
                            return true;
                        }
                        kixel_control::pin_transition(
                            false,
                            true,
                            pin.expires
                                .saturating_duration_since(Wall::UNIX_EPOCH)
                                .as_secs(),
                            now.saturating_duration_since(Wall::UNIX_EPOCH).as_secs(),
                            rules.revoked.contains(hash),
                                pin.authorities.is_empty(),
                        ) != 0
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
