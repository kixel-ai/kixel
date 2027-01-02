# [S] Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons

## Goal

Adopt the `moq-relay` and `moq-auth` admission capabilities already available
in pinned `moq-dev/moq` across `rattle/kixel_policy` and
`crates/kixel/src/policy.rs`:

1. **In-place inbound mTLS peer grant updates (`rattle/kixel_policy`,
   `policy.rs`):** when `rules.kixel == true` and a live accepted peer's
   `publish`, `subscribe`, or tunnel/push `directions` change while its
   certificate stays valid and its `root` is unchanged, update its grant in
   place via `lease::Producer::update(grant)` instead of revoking and dropping
   the mTLS session. Keep hard `Reason::Forbidden` revocation on `peer.root`
   changes (because `moq-relay/src/auth.rs:714-729` makes a `Reconnect`-draining
   connection lease unrevocable until the drain deadline), on certificate
   revocation/withdrawal, and when `rules.kixel == false` with nonempty tunnel
   scopes (preserving `#53`).
2. **Client JWT `Grant::metadata` (`jti`) and `Grant::publish.exclude_hidden`:**
   stamp `{"jti": <token_id>}` into `grant.metadata` when a verified client JWT
   carries `claims.id` (enabling `moq-net` `N:1` `PUSH` `Offer::epoch`
   replacement across reconnects and stable caller attribution on `DIAL`/`PUSH`),
   and populate `grant.publish.exclude_hidden` for non-hidden client JWT
   publish prefixes (blocking wildcard `publish: [""]` clients from spoofing
   `.kixel/...` or `.stats/...` while still permitting standalone explicit
   dot-prefixed publish grants such as `publish: [".kixel/node/<id>"]` or
   root-scoped `root: "<root>/.kixel/node/<id>", publish: [""]`).
3. **Structured admission refusal `Reason`s (`policy.rs`):** map expired JWTs,
   malformed credentials, and authorization denials to
   `moq_auth::refusal::Reason::{Expired, Malformed, Forbidden}` instead of
   collapsing every refusal to `Reason::Refused`.

Non-goals: in-place scope updates on outbound dialed cluster links (`DialTarget::same_rights`
in `moq-relay/src/cluster/dial.rs:55-57` currently redials on scope changes;
tracked in [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) and
[runtime-kixel-toggle.md](/quest/m2/runtime-kixel-toggle.md)); reserving
`.kixel/` from client/peer `subscribe` grants (owned by
[control-reliability-and-report-isolation.md](/quest/m1/control-reliability-and-report-isolation.md));
adding client JWT `dial`/`accept` claims (owned by
[client-jwt-tunnels.md](/quest/m2/client-jwt-tunnels.md)); closing unrelated
`kixel_policy` AnTT proof gaps (owned by
[harden-kixel-policy-proofs.md](/quest/m3/harden-kixel-policy-proofs.md)).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit):

- **Stamp `{"jti": claims.id}` into `Grant::metadata` when a verified client
  JWT carries `jti`.** ✅ Enables `moq-net` `N:1` `PUSH` `Offer::epoch`
  replacement across reconnects (which requires non-empty stable peer metadata
  per `moq-net/src/link/push.rs:106-109`) and gives `DIAL`/`PUSH` acceptors a
  stable caller identifier without leaking credentials (rejected: leaving
  `Grant::metadata` empty for client JWTs).
- **Populate `Grant::publish.exclude_hidden` for non-hidden client JWT publish
  prefixes while keeping explicit dot-prefixed publish grants allowed.** ✅
  Blocks wildcard `publish: [""]` or `publish: ["cam"]` clients from spoofing
  `.kixel/...` or `.stats/...` while preserving edge-to-hub uplink JWTs minted
  with explicit `publish: [".kixel/node/<id>"]` (rejected: leaving
  `publish.exclude_hidden` empty).

Agent decisions:

- **Update accepted peer scopes in place when `rules.kixel == true`, keep
  hard `Reason::Forbidden` on `peer.root` changes, and preserve
  `moq_auth::refusal::Reason::{Expired, Malformed, Forbidden}`.** ✅ Verified
  in `moq-relay/src/auth/refresh.rs:785-809` that `Change::Grant` updates
  `publish`, `subscribe`, `dial`, `accept`, `push`, `listen`, `expires`,
  `tier`, `label`, `publisher`, `metadata`, and bitrate caps live on both MoQ
  and `Handle::Link` sessions. Keeping `Reason::Forbidden` on `peer.root`
  changes avoids `moq-relay/src/auth.rs:714-729`'s `Watch::Drained` behavior
  where a `Reconnect`-draining connection lease keeps its old grant and cannot
  be revoked by a subsequent snapshot before the drain deadline.

Implementation guidance:

1. **Extend `rattle/kixel_policy` lease actions and proofs (`engine.rt`,
   `specs/Lib.antt`):**
   - Evolve `Action` in `rattle/kixel_policy/src/engine.rt` so `replace_rules`
     distinguishes:
     - in-place update (`Action::Update(Grant)` or equivalent carrying updated
       `publish`, `subscribe`, `directions`, and `expires`) when the peer cert
       remains valid, `peer.root == lease.root`, and (when `rules.kixel == false`)
       the existing lease holds no active tunnel/push directions;
     - hard revoke (`Action::Revoke`) when the cert is revoked, expired, or
       removed, when `peer.root` changed, or when `rules.kixel == false` and
       the lease still holds nonempty tunnel/push directions (preserving
       `#53`'s fail-closed guarantee from
       [policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)).
   - Strengthen `specs/Lib.antt` so every `Action::Update` proves `Bounded`,
     `Clear`, `peer.root == lease.root`, `rules.kixel == false => Disabled`,
     and exact equality between the returned scopes and the new peer's
     effective scopes. Regenerate via `just mir` and verify via `just rattle`.
2. **Wire live updates, metadata, `exclude_hidden`, and refusal reasons
   (`crates/kixel/src/policy.rs`):**
   - In `Policy::replace`, apply in-place grant updates via
     `handle.producer.update(grant)` whenever any grant field changed, and
     revoke with `Reason::Forbidden` on `Action::Revoke`.
   - In client JWT admission, when `claims.id` is `Some(id)`, populate
     `grant.metadata.insert("jti".into(), id.to_string())` (never use
     per-connection `request.id`, which changes on reconnect and would defeat
     `Offer::epoch` replacement).
   - For client JWT `publish`, add every non-hidden prefix in
     `grant.publish.path` (`!prefix.is_hidden()`) to
     `grant.publish.exclude_hidden`. Because `moq_net::Prefixes` collapses
     covering sets such as `["", ".kixel/node/edge"]` into `[""]` during JWT
     parsing and `Publish::exclude_hidden` overrides covering prefixes
     (`moq-auth/src/grant.rs:155-159`), any JWT carrying a covering non-hidden
     prefix like `""` is fail-closed against hidden paths beneath it. A single
     control-mode uplink token that needs to publish both ordinary prefixes and
     `.kixel/node/<id>` should list non-covering prefixes (for example
     `publish: ["cam", ".kixel/node/edge"]`, where `Prefixes` does not collapse
     them and `exclude_hidden: ["cam"]` does not reach `.kixel/node/edge`), or
     use a standalone explicit hidden-prefix (`publish: [".kixel/node/<id>"]`)
     or root-scoped (`root: "<root>/.kixel/node/<id>", publish: [""]`) token.
     Update any `"wide"` token test in `crates/kixel/src/control/test/reports.rs`
     that previously published `.kixel/node/ghost` under `publish: [""]` to
     assert refusal for wildcard tokens and verify explicit `.kixel/node/...`
     grants still work.
   - Map `VerifyingSet::verify` errors (`moq_auth::Error::TokenExpired` ->
     `Reason::Expired`, malformed JWT/UTF-8/kind/duplicate/mismatch ->
     `Reason::Malformed`, revoked/unknown/path/no-keys -> `Reason::Forbidden`)
     into `moq_auth::Refusal` on `moq_relay::auth::Error::Refused`.
3. **Real-node integration and refusal tests (`crates/kixel/src/policy/test.rs`,
   `crates/kixel/src/integration/`):**
   - **Live accepted peer scope update:** change an **inbound accepted** mTLS
     peer's `publish`, `subscribe`, `dial`, `accept`, `push`, and `listen`
     scopes via `Policy::replace` while `kixel == true`; verify the accepted
     session stays alive (no disconnect/re-admit) while newly added scopes
     immediately succeed and removed scopes are immediately refused. Verify
     `kixel: false` with active tunnel scopes and `peer.root` changes still
     revoke immediately with `Forbidden`.
   - **Client JWT `jti` metadata:** verify a JWT client with `jti` replaces an
     active `N:1` `PUSH` stream across reconnect via `Offer::epoch` and exposes
     `metadata["jti"]` to a `DIAL`/`PUSH` acceptor, while a JWT without `jti`
     sends empty metadata.
   - **Hidden-publish exclusion:** verify both a wildcard `publish: [""]` JWT
     and a mixed covering `publish: ["", ".kixel/node/edge"]` JWT (collapsed to
     `[""]` by `Prefixes`) are refused when publishing `.kixel/node/edge` or
     `.stats/node`, while non-covering multi-prefix
     `publish: ["cam", ".kixel/node/edge"]`, standalone explicit
     `root: "org", publish: [".kixel/node/edge"]`, and root-scoped
     `root: "org/.kixel/node/edge", publish: [""]` JWTs all succeed on
     `.kixel/node/edge` (and verify the wildcard refusal test fails if
     `exclude_hidden` is removed).
   - **Refusal reasons:** verify expired client JWT produces
     `SessionError::Expired`, malformed JWT produces `MalformedAuthToken`, and
     wrong-path/revoked peer produces `Unauthorized` (verifying refusal tests
     fail if the mapping is removed).

Tests: `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`, and
native Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check` after regenerating `rattle/kixel_policy/src/generated/`

## Related

- [Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled](/quest/m2/policy-kixel-off-revocation.md) - owns `#53` (`kixel: false` normalization in `rattle/kixel_policy/src/engine.rt`)
- [Toggle kixel services at runtime without rebuilding Relay](/quest/m2/runtime-kixel-toggle.md) - extends live scope updates to dialed cluster links and `kixel: false` transitions once `moq#15268` lands
- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - adds client JWT `dial`/`accept` grants alongside `policy.rs` and `rattle/kixel_policy/src/client.rt`
- [Isolate .kixel node reports from client and peer subscriptions](/quest/m1/isolate-kixel-node-reports.md) - reserves `.kixel/` on subscribe grants using constant peer `subscribe.exclude_hidden` so live peer `subscribe` updates stay in place
- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends remaining `rattle/kixel_policy` AnTT proofs
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits live peer grant updates, `jti` metadata, and hidden-publish exclusion
