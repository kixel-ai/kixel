//! Admission policy and live mTLS peer leases.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use kio::clock::Wall;
use kixel_policy::{self as engine, Action, Refusal};
use moq_auth::lease::{Consumer, Producer, Reason};
use moq_relay::auth::Error;

#[derive(Clone)]
pub(crate) struct Policy(Arc<Mutex<State>>);

#[derive(Clone, Default)]
pub(crate) struct Rules {
    pub keys: moq_auth::VerifyingSet,
    pub peers: Vec<PeerAdmission>,
    pub revoked: BTreeSet<String>,
    pub deadlines: BTreeMap<String, Wall>,
    pub kixel: bool,
    /// Where accepted peers are counted. `cluster.tier` covers dialed links.
    pub tier: Option<String>,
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

pub(crate) async fn admit_loop(mut admissions: moq_relay::auth::Admissions, policy: Policy) {
    while let Some(admission) = admissions.next().await {
        // Embedded refreshes retain the original Connect query. Only the
        // newly attached token authenticates the refresh.
        match policy.decide(&admission.request, admission.attached()) {
            Ok(lease) => admission.grant(lease),
            Err(error) => {
                tracing::debug!(?error, "kixel admission refused");
                admission.refuse(error)
            }
        }
    }
}

// A lease ID has exactly one handle here and one certificate in the
// engine. Release revoked and disconnected IDs before unlocking.
struct State {
    engine: engine::PolicyEngine,
    keys: moq_auth::VerifyingSet,
    active: BTreeMap<u64, Handle>,
    #[cfg(test)]
    rules: Rules,
}

struct Handle {
    producer: Producer,
    grant: moq_auth::Grant,
}

impl Handle {
    fn live(&self) -> bool {
        self.producer.poll_closed(&kio::Waiter::noop()).is_pending()
    }

    fn update(&mut self, grant: moq_auth::Grant) {
        if self.grant != grant {
            self.grant = grant.clone();
            self.producer.update(grant);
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
        let rules = Rules {
            keys: moq_auth::VerifyingSet::new(auth_key).expect("at most one static key"),
            peers,
            revoked: revoked_certs,
            kixel,
            ..Default::default()
        };
        Self(Arc::new(Mutex::new(State {
            engine: engine::new_engine(rules.compile()),
            keys: rules.keys.clone(),
            active: BTreeMap::new(),
            #[cfg(test)]
            rules,
        })))
    }

    /// Keep rule publication, all corresponding lease updates and registration
    /// under one lock. Callbacks can close any consumer during an update.
    #[cfg(test)]
    pub(crate) fn replace(&self, rules: Rules) {
        self.replace_at(rules, Wall::now());
    }

    /// Evaluate lease expiry against the planning time so
    /// accepted sessions share the same clock snapshot as the plan that built
    /// `rules`.
    pub(crate) fn replace_at(&self, rules: Rules, now: Wall) {
        let compiled = rules.compile();
        let mut state = self.0.lock().expect("policy poisoned");
        let now = nanos(now);
        let events = engine::replace_rules(&mut state.engine, compiled, now);
        debug_assert_eq!(events.len(), state.active.len());
        let mut gone = Vec::new();
        for (id, action) in events {
            let handle = state.active.get_mut(&id).expect("tracked peer lease");
            if handle.live()
                && let Action::Update(decision) = action
                && let Ok(updated) = grant(decision)
            {
                handle.update(updated);
                if handle.live() {
                    continue;
                }
            }
            let handle = state.active.remove(&id).expect("tracked peer lease");
            handle.producer.revoke(Reason::Forbidden);
            gone.push(id);
        }
        engine::release(&mut state.engine, gone);
        state.keys = rules.keys.clone();
        #[cfg(test)]
        {
            state.rules = rules;
        }
    }

    #[cfg(test)]
    pub(crate) fn rules(&self) -> Rules {
        self.0.lock().expect("policy poisoned").rules.clone()
    }

    #[cfg(test)]
    pub(crate) fn admit(&self, request: &moq_auth::Request) -> Result<Consumer, Error> {
        self.decide(request, request.event.auth().is_some())
    }

    fn decide(&self, request: &moq_auth::Request, attached: bool) -> Result<Consumer, Error> {
        let mut state = self.0.lock().expect("policy poisoned");
        let fields = form_fields(request.query.as_deref());
        if let Some(tls) = &request.tls {
            let cert = engine::certificate(
                tls.fingerprint.trim().as_bytes(),
                tls.chain
                    .iter()
                    .map(|hash| hash.trim().as_bytes().to_vec())
                    .collect(),
                tls.expires.map(nanos),
            )
            .map_err(policy_refusal)?;
            let mut gone = Vec::new();
            state.active.retain(|id, handle| {
                if handle.live() {
                    return true;
                }
                gone.push(*id);
                false
            });
            if !gone.is_empty() {
                engine::release(&mut state.engine, gone);
            }
            let (id, decision) = engine::admit_peer(
                &mut state.engine,
                cert,
                attached,
                request.token.is_some(),
                fields,
                &moq_auth::path::normalize(&request.path),
            )
            .map_err(policy_refusal)?;
            let grant =
                grant(decision).inspect_err(|_| engine::release(&mut state.engine, vec![id]))?;
            let (producer, consumer) = Producer::new(grant.clone());
            state.active.insert(id, Handle { producer, grant });
            return Ok(consumer);
        }
        let token = engine::client_token(
            !state.keys.keys().is_empty(),
            attached,
            request
                .token
                .as_ref()
                .map(|token| (token.kind, token.value.clone())),
            engine::query_jwts(fields),
        )
        .map_err(policy_refusal)?;
        let claims = state.keys.verify(&token).map_err(verify_refusal)?;
        let decision = engine::admit_client(
            &state.engine,
            verified(&claims),
            &moq_auth::path::normalize(&request.path),
        )
        .map_err(policy_refusal)?;
        let mut grant = grant(decision)?;
        if let Some(id) = &claims.id {
            grant.metadata.insert("jti".into(), id.to_string());
        }
        grant.publish.exclude_hidden = client_exclude_hidden(&grant.publish.path);
        Ok(Consumer::fixed(grant))
    }
}

fn nanos(time: Wall) -> u64 {
    // Wall stores a u64 count of nanoseconds since the Unix epoch.
    time.saturating_duration_since(Wall::UNIX_EPOCH).as_nanos() as u64
}

fn wall(nanos: u64) -> Wall {
    Wall::UNIX_EPOCH + Duration::from_nanos(nanos)
}

fn paths(prefixes: &moq_net::Prefixes) -> Vec<String> {
    prefixes
        .iter()
        .map(|prefix| prefix.as_str().to_owned())
        .collect()
}

/// Dialed peers export from the local mount (global when omitted).
pub(crate) fn peer_export(
    root: &str,
    subscribe: &moq_net::Prefixes,
) -> anyhow::Result<moq_net::Prefixes> {
    engine::peer_subscribe(Some(root.to_owned()), "", paths(subscribe))
        .into_iter()
        .map(|path| Ok(path.parse()?))
        .collect()
}

impl Rules {
    fn compile(&self) -> engine::Rules {
        let peers = self
            .peers
            .iter()
            .map(|peer| engine::Configured {
                id: peer.id.clone(),
                root: peer.root.clone(),
                certificates: peer
                    .cert_hashes
                    .iter()
                    .map(|hash| {
                        (
                            hash.as_bytes().to_vec(),
                            self.deadlines.get(hash).copied().map(nanos),
                        )
                    })
                    .collect(),
                publish: paths(&peer.publish),
                subscribe: paths(&peer.subscribe),
                directions: engine::Directions {
                    dial: paths(&peer.dial),
                    accept: paths(&peer.accept),
                    push: paths(&peer.push),
                    listen: paths(&peer.listen),
                },
            })
            .collect();
        let revoked = self
            .revoked
            .iter()
            .map(|hash| hash.as_bytes().to_vec())
            .collect();
        engine::new_rules(peers, revoked, self.kixel, self.tier.clone())
            .expect("configuration and snapshot hashes were validated before compilation")
    }
}

fn verified(claims: &moq_auth::Claims) -> engine::Claims {
    engine::Claims {
        root: moq_auth::path::normalize(&claims.root),
        publish: paths(&claims.publish.path),
        subscribe: paths(&claims.subscribe.path),
        publish_rate: claims.publish.rate.map(u64::from),
        subscribe_rate: claims.subscribe.rate.map(u64::from),
        push: paths(&claims.push),
        listen: paths(&claims.listen),
        expires: claims.expires.map(nanos),
    }
}

fn grant(decision: engine::Grant) -> Result<moq_auth::Grant, Error> {
    let prefixes = |paths: Vec<String>| -> Result<moq_auth::Prefixes, Error> {
        paths
            .into_iter()
            .map(|path| path.parse().map_err(|_| policy_refusal(Refusal::Path)))
            .collect()
    };
    let rate = |value: u64| {
        moq_auth::Rate::from_bps(value)
            .map_err(|_| refused_with(moq_auth::refusal::Reason::Malformed, "invalid rate"))
    };
    let mut grant =
        moq_auth::Grant::new(prefixes(decision.publish)?, prefixes(decision.subscribe)?);
    grant.link = decision.peer.then_some(moq_auth::Link::Peer);
    grant.root = decision.root;
    grant.tier = decision.tier;
    grant.publish.rate = decision.publish_rate.map(rate).transpose()?;
    grant.subscribe.rate = decision.subscribe_rate.map(rate).transpose()?;
    grant.dial = prefixes(decision.directions.dial)?;
    grant.accept = prefixes(decision.directions.accept)?;
    grant.push = prefixes(decision.directions.push)?;
    grant.listen = prefixes(decision.directions.listen)?;
    grant.expires = decision.expires.map(wall);
    Ok(grant)
}

fn form_fields(query: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

fn has_hidden_segment(prefix: &moq_auth::Prefix) -> bool {
    moq_net::path::parts(prefix.as_str()).any(|part| part.starts_with('.'))
}

fn client_exclude_hidden(publish: &moq_auth::Prefixes) -> moq_auth::Prefixes {
    if publish.iter().any(has_hidden_segment) {
        publish
            .iter()
            .filter(|prefix| !has_hidden_segment(prefix))
            .cloned()
            .collect()
    } else {
        moq_auth::Prefixes::all()
    }
}

fn verify_refusal(error: moq_auth::Error) -> Error {
    use moq_auth::refusal::Reason as RefusalReason;
    if let moq_auth::Error::Refused(refusal) = error {
        return Error::Refused(refusal);
    }
    let (reason, message) = match &error {
        moq_auth::Error::TokenExpired => (RefusalReason::Expired, "client JWT is expired"),
        moq_auth::Error::Jwt(message) if message == "InvalidSignature" => {
            (RefusalReason::Forbidden, "client JWT signature is invalid")
        }
        moq_auth::Error::Jwt(_)
        | moq_auth::Error::Base64(_)
        | moq_auth::Error::Json(_)
        | moq_auth::Error::Utf8(_)
        | moq_auth::Error::InvalidRoot(_)
        | moq_auth::Error::Prefix(_)
        | moq_auth::Error::InvalidAlgorithm(_) => {
            (RefusalReason::Malformed, "client JWT is malformed")
        }
        moq_auth::Error::Key(_) => (
            RefusalReason::Forbidden,
            "client JWT signing key is not trusted",
        ),
        moq_auth::Error::TokenNotYetValid => {
            (RefusalReason::Forbidden, "client JWT is not yet valid")
        }
        moq_auth::Error::UselessToken => (RefusalReason::Forbidden, "client JWT grants no scopes"),
        moq_auth::Error::ScopeExceeded => (
            RefusalReason::Forbidden,
            "client JWT exceeds permitted scope",
        ),
        moq_auth::Error::RootMismatch(_) => {
            (RefusalReason::Forbidden, "client JWT root does not match")
        }
        moq_auth::Error::NoAccess(_) => (
            RefusalReason::Forbidden,
            "client JWT does not permit this path",
        ),
        _ => (RefusalReason::Refused, "client JWT verification failed"),
    };
    refused_with(reason, message)
}

fn policy_refusal(reason: Refusal) -> Error {
    use moq_auth::refusal::Reason as RefusalReason;
    let (code, message) = match reason {
        Refusal::MixedCredentials => (
            RefusalReason::Malformed,
            "peer certificate cannot be combined with client credentials",
        ),
        Refusal::InvalidLeaf => (
            RefusalReason::Malformed,
            "peer certificate fingerprint is invalid",
        ),
        Refusal::InvalidChain => (
            RefusalReason::Malformed,
            "peer certificate chain contains an invalid hash",
        ),
        Refusal::WrongLeaf => (
            RefusalReason::Malformed,
            "peer certificate chain does not start with its leaf",
        ),
        Refusal::Revoked => (RefusalReason::Forbidden, "peer certificate is revoked"),
        Refusal::UnknownPeer => (
            RefusalReason::Forbidden,
            "peer certificate is not configured",
        ),
        Refusal::Exhausted => (RefusalReason::Refused, "peer lease IDs exhausted"),
        Refusal::NoKeys => (
            RefusalReason::Forbidden,
            "client JWT authentication is not configured",
        ),
        Refusal::Duplicate => (
            RefusalReason::Malformed,
            "client query carries multiple JWTs",
        ),
        Refusal::WrongKind => (RefusalReason::Malformed, "client credential is not a JWT"),
        Refusal::InvalidUtf8 => (RefusalReason::Malformed, "client JWT is not UTF-8"),
        Refusal::MissingAttached => (RefusalReason::Malformed, "attached client JWT is required"),
        Refusal::Mismatch => (
            RefusalReason::Malformed,
            "client JWT differs between setup and query",
        ),
        Refusal::Missing => (RefusalReason::Refused, "client JWT is required"),
        Refusal::Path => (
            RefusalReason::Forbidden,
            "client JWT does not cover this path",
        ),
    };
    refused_with(code, message)
}

fn refused_with(reason: moq_auth::refusal::Reason, message: &'static str) -> Error {
    tracing::warn!(%reason, ?message, "admission refused");
    let mut refusal = moq_auth::Refusal::default();
    refusal.reason = reason;
    Error::Refused(refusal)
}

#[cfg(test)]
mod test;
