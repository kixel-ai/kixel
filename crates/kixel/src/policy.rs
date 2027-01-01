//! Admission policy and live mTLS peer leases.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Context;
use kio::clock::Wall;
use moq_auth::lease::{Consumer, Producer, Reason};

use crate::config::normalize_hash;

// AUTH_OK sends remaining milliseconds, added to the receiver's u64-ns wall
// clock. Reserve the high bit for positive clock skew and time in transit.
// This also bounds RFC 5280 year-9999 expiries saturated by the TLS stack.
fn wire_expiry(expires: Wall) -> Wall {
    expires.min(Wall::UNIX_EPOCH + Duration::from_nanos(i64::MAX as u64))
}

#[derive(Clone)]
pub(crate) struct Policy(Arc<Mutex<State>>);

struct State {
    auth_key: Option<moq_auth::VerifyingKey>,
    peers: Vec<PeerAdmission>,
    revoked_certs: BTreeSet<String>,
    kixel: bool,
    active: Vec<ActiveLease>,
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

struct ActiveLease {
    id: String,
    chain: BTreeSet<String>,
    producer: Producer,
    grant: moq_auth::Grant,
}

impl ActiveLease {
    fn is_live(&self) -> bool {
        self.producer.poll_closed(&kio::Waiter::noop()).is_pending()
    }

    fn matches(&self, peer_id: Option<&str>, hash: Option<&str>) -> bool {
        peer_id == Some(&self.id) || hash.is_some_and(|hash| self.chain.contains(hash))
    }
}

pub(crate) async fn admit_loop(mut admissions: moq_relay::auth::Admissions, policy: Policy) {
    while let Some(admission) = admissions.next().await {
        match policy.admit(&admission.request) {
            Ok(lease) => admission.grant(lease),
            Err(error) => {
                tracing::debug!(?error, "kixel admission refused");
                admission.refuse(error)
            }
        }
    }
}

impl Policy {
    pub(crate) fn new(
        auth_key: Option<moq_auth::VerifyingKey>,
        peers: Vec<PeerAdmission>,
        revoked_certs: BTreeSet<String>,
        kixel: bool,
    ) -> Self {
        Self(Arc::new(Mutex::new(State {
            auth_key,
            peers,
            revoked_certs,
            kixel,
            active: Vec::new(),
        })))
    }

    pub(crate) fn admit(
        &self,
        request: &moq_auth::Request,
    ) -> Result<Consumer, moq_relay::auth::Error> {
        self.0.lock().expect("policy poisoned").admit(request)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "called by the forthcoming control client")
    )]
    pub(crate) fn renew_matching(
        &self,
        peer_id: Option<&str>,
        chain_hash: Option<&str>,
        expires: Wall,
    ) -> anyhow::Result<usize> {
        let hash = chain_hash.map(normalize_hash).transpose()?;
        let mut state = self.0.lock().expect("policy poisoned");
        let mut updated = 0;
        state.active.retain_mut(|lease| {
            let matches = lease.matches(peer_id, hash.as_deref());
            if matches {
                lease.grant.expires = Some(wire_expiry(expires));
                lease.producer.update(lease.grant.clone());
            }
            // Producer::update ignores closed leases. Sample liveness *after*
            // the update: closure is irreversible, so every surviving match
            // has the new grant even if a consumer disconnected mid-scan.
            let live = lease.is_live();
            updated += usize::from(matches && live);
            live
        });
        Ok(updated)
    }

    /// Remove the peer or deny the chain hash before releasing any matching
    /// lease. A racing admission either gets revoked here or sees the new rules.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "called by the forthcoming control client")
    )]
    pub(crate) fn revoke_matching(
        &self,
        peer_id: Option<&str>,
        chain_hash: Option<&str>,
    ) -> anyhow::Result<usize> {
        let hash = chain_hash.map(normalize_hash).transpose()?;
        let mut state = self.0.lock().expect("policy poisoned");
        if let Some(id) = peer_id {
            state.peers.retain(|peer| peer.id != id);
        }
        if let Some(hash) = &hash {
            state.revoked_certs.insert(hash.clone());
        }
        let mut revoked = 0;
        for lease in state
            .active
            .extract_if(.., |lease| lease.matches(peer_id, hash.as_deref()))
        {
            if lease.is_live() && lease.producer.revoke(Reason::Forbidden) == Reason::Forbidden {
                revoked += 1;
            }
        }
        Ok(revoked)
    }
}

impl State {
    fn admit(&mut self, request: &moq_auth::Request) -> Result<Consumer, moq_relay::auth::Error> {
        if let Some(tls) = &request.tls {
            if request.event.auth().is_some()
                || request.token.is_some()
                || has_jwt_query(request.query.as_deref())
            {
                return Err(refused(
                    "peer certificate cannot be combined with client credentials",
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
            self.active.retain(ActiveLease::is_live);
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
            grant.expires = tls.expires.map(wire_expiry);
            let (producer, consumer) = Producer::new(grant.clone());
            self.active.push(ActiveLease {
                id: peer.id.clone(),
                chain: chain.into_iter().collect(),
                producer,
                grant,
            });
            return Ok(consumer);
        }
        let Some(key) = &self.auth_key else {
            return Err(refused("client JWT authentication is not configured"));
        };
        let attached = request.event.auth().is_some();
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
        if self.kixel {
            grant.push = permissions.push;
            grant.listen = permissions.listen;
        }
        grant.expires = claims.expires;
        Ok(Consumer::fixed(grant))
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

#[cfg(test)]
mod test;
