//! Admission policy and live mTLS peer leases.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Context;

use crate::config::normalize_hash;

static NEXT_CONNECTION_HANDLE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct Policy {
    pub(crate) auth_key: Option<moq_auth::VerifyingSet>,
    pub(crate) peers: Vec<PeerAdmission>,
    pub(crate) revoked_certs: BTreeSet<String>,
    pub(crate) kixel: bool,
    pub(crate) active: Arc<Mutex<HashMap<u64, ActiveLease>>>,
}

#[derive(Clone, Debug)]
pub(crate) struct PeerAdmission {
    pub(crate) id: String,
    pub(crate) root: Option<String>,
    pub(crate) cert_hashes: BTreeSet<String>,
    pub(crate) publish: moq_net::Prefixes,
    pub(crate) subscribe: moq_net::Prefixes,
    pub(crate) push: moq_net::Prefixes,
    pub(crate) listen: moq_net::Prefixes,
    pub(crate) dial: moq_net::Prefixes,
    pub(crate) accept: moq_net::Prefixes,
}

#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct ActiveLease {
    pub(crate) leaf: String,
    pub(crate) original_expiry: Option<kio::clock::Wall>,
    pub(crate) id: String,
    pub(crate) chain: BTreeSet<String>,
    pub(crate) producer: moq_auth::lease::Producer,
    pub(crate) grant: moq_auth::Grant,
}

type PeerLease = (
    u64,
    String,
    BTreeSet<String>,
    moq_auth::lease::Producer,
    moq_auth::lease::Consumer,
);
type AdmissionResult =
    std::result::Result<(moq_auth::Grant, Option<PeerLease>), moq_relay::auth::Error>;

pub(crate) async fn admit_loop(mut admissions: moq_relay::auth::Admissions, policy: Policy) {
    while let Some(admission) = admissions.next().await {
        policy.respond(admission, &Default::default());
    }
}

impl Policy {
    pub(crate) fn respond(
        &self,
        admission: moq_relay::auth::Admission,
        deadlines: &std::collections::BTreeMap<String, kio::clock::Wall>,
    ) {
        // Embedded admissions keep the original Connect facts, including
        // its query. Only the new token authenticates an in-band refresh.
        match self.decide(&admission.request, admission.attached()) {
            Ok((grant, lease)) => {
                let consumer = if let Some((handle, id, chain, producer, consumer)) = lease {
                    {
                        self.prune();
                        let mut active = self
                            .active
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let leaf =
                            normalize_hash(&admission.request.tls.as_ref().unwrap().fingerprint)
                                .unwrap();
                        let mut grant = grant;
                        let original_expiry = grant.expires;
                        if let Some(deadline) =
                            self.peers.iter().find(|p| p.id == id).and_then(|p| {
                                p.cert_hashes.iter().filter_map(|h| deadlines.get(h)).max()
                            })
                        {
                            grant.expires = Some(*deadline);
                            producer.update(grant.clone());
                        }
                        active.insert(
                            handle,
                            ActiveLease {
                                leaf,
                                original_expiry,
                                id,
                                chain,
                                producer,
                                grant: grant.clone(),
                            },
                        );
                    }
                    consumer
                } else {
                    moq_auth::lease::Consumer::fixed(grant)
                };
                admission.grant(consumer);
            }
            Err(error) => {
                tracing::debug!(?error, "kixel admission refused");
                admission.refuse(error)
            }
        }
    }
}

impl Policy {
    pub(crate) fn replace(&mut self, rules: crate::control::Rules) {
        self.prune();
        let now = kio::clock::Wall::now();
        let mut active = self.active.lock().expect("policy poisoned");
        for (_, lease) in active.extract_if(|_, lease| {
            if !lease.chain.is_disjoint(&rules.revoked) {
                return true;
            }
            let Some(peer) = rules.peers.iter().find(|p| p.id == lease.id) else {
                return true;
            };
            if !peer.cert_hashes.contains(&lease.leaf)
                && lease.original_expiry.is_none_or(|end| end > now)
            {
                return true;
            }
            let Some(previous) = self.peers.iter().find(|p| p.id == lease.id) else {
                return true;
            };
            if peer.root != previous.root
                || peer.dial != previous.dial
                || peer.accept != previous.accept
                || peer.push != previous.push
                || peer.listen != previous.listen
            {
                return true;
            }
            lease.grant.expires = peer
                .cert_hashes
                .iter()
                .map(|hash| rules.deadlines[hash])
                .max();
            lease.producer.update(lease.grant.clone());
            false
        }) {
            lease.producer.revoke(moq_auth::lease::Reason::Forbidden);
        }
        self.peers = rules.peers;
        self.revoked_certs = rules.revoked;
        self.kixel = rules.kixel;
        self.auth_key = Some(rules.keys);
    }
}

#[allow(dead_code)]
impl Policy {
    fn prune(&self) {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, lease| {
                lease
                    .producer
                    .poll_closed(&kio::Waiter::noop())
                    .is_pending()
            });
    }

    pub(crate) fn matching_handles(
        &self,
        peer_id: Option<&str>,
        chain_hash: Option<&str>,
    ) -> Vec<u64> {
        self.prune();
        let hash = chain_hash.and_then(|hash| normalize_hash(hash).ok());
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, lease)| {
                peer_id.is_some_and(|id| lease.id == id)
                    || hash.as_ref().is_some_and(|hash| lease.chain.contains(hash))
            })
            .map(|(handle, _)| *handle)
            .collect()
    }

    pub(crate) fn renew_matching(
        &self,
        peer_id: Option<&str>,
        chain_hash: Option<&str>,
        expires: kio::clock::Wall,
    ) -> usize {
        let handles = self.matching_handles(peer_id, chain_hash);
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in &handles {
            if let Some(lease) = active.get_mut(handle) {
                lease.grant.expires = Some(expires);
                lease.producer.update(lease.grant.clone());
            }
        }
        handles.len()
    }

    pub(crate) fn revoke_matching(
        &self,
        peer_id: Option<&str>,
        chain_hash: Option<&str>,
        reason: moq_auth::lease::Reason,
    ) -> usize {
        let handles = self.matching_handles(peer_id, chain_hash);
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in &handles {
            if let Some(lease) = active.remove(handle) {
                lease.producer.revoke(reason.clone());
            }
        }
        handles.len()
    }

    #[cfg(test)]
    pub(crate) fn admit(&self, request: &moq_auth::Request) -> AdmissionResult {
        self.decide(request, request.event.auth().is_some())
    }

    fn decide(&self, request: &moq_auth::Request, attached: bool) -> AdmissionResult {
        if let Some(tls) = &request.tls {
            if attached
                || request
                    .token
                    .as_ref()
                    .is_some_and(|token| !token.value.is_empty())
                || has_jwt_query(request.query.as_deref())
            {
                return Err(refused(
                    "peer certificate cannot be combined with a client JWT",
                ));
            }
            let leaf = normalize_hash(&tls.fingerprint)
                .map_err(|_| refused("peer certificate fingerprint is invalid"))?;
            let chain = if tls.chain.is_empty() {
                vec![leaf.clone()]
            } else {
                tls.chain
                    .iter()
                    .map(|hash| {
                        normalize_hash(hash)
                            .map_err(|_| refused("peer certificate chain contains an invalid hash"))
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?
            };
            if chain.first() != Some(&leaf) {
                return Err(refused(
                    "peer certificate chain does not start with its leaf",
                ));
            }
            if chain.iter().any(|hash| self.revoked_certs.contains(hash)) {
                return Err(refused("peer certificate is revoked"));
            }
            let Some(peer) = self
                .peers
                .iter()
                .find(|peer| peer.cert_hashes.contains(&leaf))
            else {
                return Err(refused("peer certificate is not configured"));
            };
            let mut grant = moq_auth::Grant::new(peer.publish.clone(), peer.subscribe.clone());
            grant.root = peer.root.clone();
            grant.link = Some(moq_auth::Link::Peer);
            if self.kixel {
                grant.dial = peer.dial.clone();
                grant.accept = peer.accept.clone();
                // mTLS peers receive only the directional scopes configured for
                // their certificate. Client JWTs are never consulted here.
                grant.push = peer.push.clone();
                grant.listen = peer.listen.clone();
            }
            grant.expires = tls.expires.filter(|expires| {
                // AUTH_OK carries a millisecond duration that the peer adds to its
                // u64-nanosecond wall clock. Keep ordinary certificate expiries while
                // refusing an unrepresentable far-future certificate deadline.
                let wire_max =
                    std::time::SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::MAX - 1_000_000);
                std::time::SystemTime::from(*expires) <= wire_max
            });
            let handle = NEXT_CONNECTION_HANDLE.fetch_add(1, Ordering::Relaxed);
            let (producer, consumer) = moq_auth::lease::Producer::new(grant.clone());
            let chain = chain.into_iter().collect();
            return Ok((
                grant,
                Some((handle, peer.id.clone(), chain, producer, consumer)),
            ));
        }
        let Some(key) = &self.auth_key else {
            return Err(refused("client JWT authentication is not configured"));
        };
        let query_token = if attached {
            Vec::new()
        } else {
            query_jwts(request.query.as_deref())
        };
        if query_token.len() > 1 {
            return Err(refused("client query carries multiple JWTs"));
        }
        let setup_token = if let Some(token) = request.token.as_ref() {
            if token.kind != moq_auth::Token::OUT_OF_BAND {
                return Err(refused("client credential is not a JWT"));
            }
            Some(
                std::str::from_utf8(&token.value)
                    .map_err(|_| refused("client JWT is not UTF-8"))?,
            )
        } else {
            None
        };
        if attached && setup_token.is_none() {
            return Err(refused("attached client JWT is required"));
        }
        if let (Some(setup), Some(query)) = (setup_token, query_token.first())
            && setup != query
        {
            return Err(refused("client JWT differs between setup and query"));
        }
        let token = setup_token
            .or_else(|| query_token.first().map(String::as_str))
            .context("client JWT is required")
            .map_err(|_| refused("client JWT is required"))?;
        let claims = key
            .verify(token)
            .map_err(|_| refused("client JWT verification failed"))?;
        let permissions = claims
            .authorize(&request.path)
            .map_err(|_| refused("client JWT does not cover this path"))?;
        let mut grant = moq_auth::Grant::new(permissions.publish, permissions.subscribe);
        grant.publish.rate = claims.publish.rate;
        grant.subscribe.rate = claims.subscribe.rate;
        grant.push = permissions.push;
        grant.listen = permissions.listen;
        grant.expires = claims.expires;
        Ok((grant, None))
    }
}
pub(crate) fn query_jwts(query: Option<&str>) -> Vec<String> {
    query
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .filter(|(name, value)| name == "jwt" && !value.is_empty())
                .map(|(_, value)| value.into_owned())
                .collect()
        })
        .unwrap_or_default()
}
pub(crate) fn has_jwt_query(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "jwt")
    })
}
pub(crate) fn refused(message: &str) -> moq_relay::auth::Error {
    tracing::warn!(%message, "admission refused");
    moq_relay::auth::Error::Refused(Default::default())
}
