//! Compile a complete control event before exposing any of its grants.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use kio::clock::Wall;
use moq_net::{Path, Prefixes};
use moq_relay::cluster::{Cluster, Dial, Peer};
use serde::{Deserialize, Serialize};

use super::{CLUSTER_TIER, identity, report};
use crate::{
    LOCAL_COST, UPSTREAM_COST,
    config::{ensure_secure_url, normalize_hash, upstream_root},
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
        ensure!(
            url.has_host() && self.url.contains("://"),
            "missing control peer authority"
        );
        // Match the relay's dial identity before checking duplicates and
        // looking up the live connection that owns retained pins.
        let path = format!("/{}", moq_auth::path::normalize(url.path()));
        ensure!(!Cluster::is_lan_path(&path), "reserved LAN discovery path");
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
    pub now: Wall,
    rules: Rules,
    authorities: Arc<BTreeSet<String>>,
    /// Unrevoked CAs from `snapshot.mesh_ca` (empty/`None` if every CA in the
    /// bundle is revoked). Used for `ca.pem` and renewal trust verification.
    pub mesh_ca: Option<String>,
    dials: Vec<(Peer, Option<String>)>,
    /// Where the uplinks expect this node's totals.
    pub reports: BTreeSet<Path>,
}

impl Plan {
    // Commit the complete verified policy before any local preflight. On a
    // crash, offline startup derives both admission and TLS from this file,
    // never from the previous ca.pem or a second set of cached grants.
    pub fn save(
        &self,
        state: &identity::State,
        snapshot: &Snapshot,
        connect: &moq_tokio::connect::Config,
    ) -> Result<()> {
        state.save_snapshot(snapshot)?;
        let client = moq_tokio::client::Config::from(connect.clone());
        for (peer, _) in &self.dials {
            client.dialable(&url::Url::parse(peer.url())?)?;
        }
        Ok(())
    }

    // Keep public keys for sessions already admitted or mid-admission while
    // `with_cluster_shutdown` refuses new external connections at the transport
    // layer. Neither peer links nor new tunnel grants may start on the retiring
    // generation.
    pub fn draining_rules(&self) -> Rules {
        Rules {
            keys: self.rules.keys.clone(),
            ..Default::default()
        }
    }

    #[cfg(test)]
    pub(super) fn dials(&self) -> &[(Peer, Option<String>)] {
        &self.dials
    }
}

fn active_mesh_ca(
    pem: &str,
    revoked: &BTreeSet<String>,
) -> Result<(Option<String>, BTreeSet<String>)> {
    // Validate the full bundle first so malformed PEM is always rejected.
    identity::roots(pem)?;
    let certs = identity::certs(pem)?;
    let hashes = moq_tokio::tls::Certificates::from_pem(pem.as_bytes())?.fingerprints();
    ensure!(
        certs.len() == hashes.len(),
        "mesh CA fingerprint count mismatch"
    );
    let mut authorities = BTreeSet::new();
    let mut active = Vec::new();
    let mut any_revoked = false;
    for (cert, hash) in certs.into_iter().zip(hashes) {
        if revoked.contains(&hash) {
            any_revoked = true;
        } else {
            authorities.insert(hash);
            active.push(cert);
        }
    }
    let filtered = if !any_revoked {
        Some(pem.to_owned())
    } else if active.is_empty() {
        None
    } else {
        let mut out = String::new();
        for cert in active {
            let encoded = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
            out.push_str("-----BEGIN CERTIFICATE-----\n");
            for chunk in encoded.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
                out.push('\n');
            }
            out.push_str("-----END CERTIFICATE-----\n");
        }
        Some(out)
    };
    Ok((filtered, authorities))
}

impl Snapshot {
    // An unavailable outbound transport cannot invalidate other links or
    // change which peers may connect inbound. Validate the whole cache first.
    pub fn offline(&self, id: &str, connect: &moq_tokio::connect::Config) -> Result<Plan> {
        let mut plan = self.plan(id)?;
        let client = moq_tokio::client::Config::from(connect.clone());
        plan.reports.clear();
        for (peer, local) in std::mem::take(&mut plan.dials) {
            match client.dialable(&url::Url::parse(peer.url())?) {
                Ok(()) => (),
                Err(error @ moq_tokio::Error::Undialable { .. }) => {
                    tracing::warn!(%error, "skipping unavailable outbound transport during offline startup");
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            if local.is_none() {
                plan.reports
                    .insert(report::path(peer.root().unwrap_or_default(), id)?);
            }
            plan.dials.push((peer, local));
        }
        Ok(plan)
    }

    pub fn plan(&self, id: &str) -> Result<Plan> {
        self.plan_at(id, Wall::now())
    }

    pub(super) fn plan_at(&self, id: &str, now: Wall) -> Result<Plan> {
        ensure!(self.id == id, "snapshot belongs to another node");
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
        let (mesh_ca, authorities) = active_mesh_ca(&self.mesh_ca, &revoked)?;
        let mut deadlines = BTreeMap::new();
        let mut urls = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut peers = vec![];
        let mut dials = vec![];
        let mut reports = BTreeSet::new();
        for upstream in &self.upstreams {
            let peer = upstream
                .link
                .peer(self.kixel, &mut urls)?
                .with_cost(UPSTREAM_COST)
                .with_upstream(true)
                .with_priority(-1)
                .with_token(&upstream.token);
            let url = url::Url::parse(peer.url())?;
            let url_root = url.path().trim_matches('/');
            upstream_root(&upstream.token, url_root)?;
            let path = report::path(&upstream.link.root, id)?;
            // Uplinks share the mesh trust store. With no active roots, drop
            // their registrations too, including any in-flight reconnect.
            if mesh_ca.is_some() {
                reports.insert(path);
                dials.push((peer, None));
            }
        }
        for local in &self.peers {
            ensure!(
                !local.id.is_empty() && local.id != self.id && ids.insert(&local.id),
                "invalid or repeated peer id"
            );
            let link = &local.link;
            let target = link
                .peer(self.kixel, &mut urls)?
                .with_cost(LOCAL_COST)
                .with_export(crate::policy::peer_export(&link.root, &Prefixes::all())?);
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
            if cert_hashes.is_empty() || authorities.is_empty() {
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
            now,
            authorities: Arc::new(authorities),
            mesh_ca,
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

struct Registration {
    target: Peer,
    handle: Dial,
    id: Option<String>,
    // Only evidence for a handshake not yet visible in cluster.peers().
    // Never added to the set of authorized fingerprints or TLS trust roots.
    pending: BTreeMap<String, Pin>,
    // Only the pins present when we first observed each live session could
    // have authenticated it. This bounds history even across many renewals.
    sessions: BTreeMap<(u64, u64), BTreeMap<String, Pin>>,
}

fn union_authorities(
    existing: &Arc<BTreeSet<String>>,
    current: &Arc<BTreeSet<String>>,
) -> Arc<BTreeSet<String>> {
    if current.is_subset(existing) {
        existing.clone()
    } else if existing.is_subset(current) {
        current.clone()
    } else {
        Arc::new(existing.union(current.as_ref()).cloned().collect())
    }
}

impl Dials {
    pub async fn apply(&mut self, cluster: &Cluster, plan: Plan) -> Result<Rules> {
        let live = cluster.peers().snapshot();
        let live: BTreeMap<_, _> = live
            .peers
            .iter()
            .map(|peer| (peer.url.trim_end_matches('/'), peer))
            .collect();
        let mut next = BTreeMap::new();
        let rules = plan.rules;
        let now = plan.now;
        for (mut target, id) in plan.dials {
            let url = url::Url::parse(target.url())?;
            let key = url.as_str().trim_end_matches('/');
            let mut old = self.0.remove(key);
            let mut allowed: BTreeMap<_, _> = target
                .fingerprints()
                .unwrap_or_default()
                .iter()
                .map(|hash| {
                    (
                        hash.clone(),
                        Pin {
                            expires: rules.deadlines[hash],
                            authorities: plan.authorities.clone(),
                        },
                    )
                })
                .collect();
            let mut sessions = BTreeMap::new();
            let mut reauthenticate = false;
            if id.is_some()
                && let Some(previous) = old.as_mut().filter(|entry| entry.id == id)
            {
                let connections = live.get(key).map_or(&[][..], |p| p.connections.as_slice());
                // A TLS handshake can complete before the relay reports its
                // connection. Preserve possible signers through that interval.
                if connections.is_empty() {
                    for (hash, current) in &mut allowed {
                        if let Some(pin) = previous.pending.get(hash) {
                            if !pin.authorities.is_disjoint(&rules.revoked) {
                                reauthenticate = true;
                                break;
                            }
                            current.authorities =
                                union_authorities(&pin.authorities, &current.authorities);
                        }
                    }
                }
                let mut pins: BTreeSet<_> = allowed.keys().cloned().collect();
                for connection in connections {
                    // A relay leg keeps its ID across transport reconnects.
                    let owner = (connection.id, live[key].reconnects);
                    let mut candidates = previous
                        .sessions
                        .remove(&owner)
                        .unwrap_or_else(|| previous.pending.clone());
                    // Unlisting a still-valid leaf is a withdrawal. Natural
                    // expiry alone preserves the session, never a new TLS dial.
                    // Relisting a previously expired leaf preserves every issuer
                    // identity that could have authenticated the live session.
                    candidates.retain(|hash, pin| {
                        if let Some(current) = allowed.get(hash) {
                            // A listed pin cannot be withdrawn by shrinking the
                            // pin set. Require a new handshake under current roots.
                            if !pin.authorities.is_disjoint(&rules.revoked) {
                                reauthenticate = true;
                                return false;
                            }
                            pin.authorities =
                                union_authorities(&pin.authorities, &current.authorities);
                            pin.expires = current.expires;
                            return true;
                        }
                        pin.expires <= now
                            && !rules.revoked.contains(hash)
                            && pin.authorities.is_disjoint(&rules.revoked)
                    });
                    pins.extend(candidates.keys().cloned());
                    sessions.insert(owner, candidates);
                }
                if reauthenticate {
                    drop(old.take());
                    sessions.clear();
                    for pin in allowed.values_mut() {
                        pin.authorities = plan.authorities.clone();
                    }
                    // The relay coalesces registrations for a URL. Observe the
                    // withdrawal before restoring just the current pins.
                    let mut peers = cluster.peers();
                    while let Some(snapshot) = peers.changed().await {
                        if !snapshot
                            .peers
                            .iter()
                            .any(|p| p.url.trim_end_matches('/') == key)
                        {
                            break;
                        }
                    }
                } else {
                    target = target.with_fingerprints(pins);
                }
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
                    pending: allowed,
                    sessions,
                },
            );
        }
        self.0 = next; // dropping every absent handle cancels its dial
        Ok(rules)
    }
}
