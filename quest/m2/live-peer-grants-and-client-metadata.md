# [S] Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons

## Goal

Adopt the `moq-relay` and `moq-auth` admission capabilities already available
in pinned `moq-dev/moq` across `rattle/kixel_policy` and
`crates/kixel/src/policy.rs`:

1. **In-place mTLS peer grant updates (`rattle/kixel_policy`, `policy.rs`):**
   when `rules.kixel == true` and a live peer's `publish`, `subscribe`, or
   tunnel/push `directions` change while its certificate stays valid and its
   `root` is unchanged, update its grant in place via
   `lease::Producer::update(grant)` instead of revoking and dropping the mTLS
   session (while preserving fail-closed `Forbidden` revocation when
   `rules.kixel == false` with nonempty tunnel scopes per `#53`).
2. **Graceful `Reconnect` drain on `peer.root` change:** end a live peer lease
   with `moq_auth::lease::Reason::Reconnect` when only `peer.root` changes (so
   `moq-relay` sends GOAWAY drain instead of hard `Unauthorized`), keeping
   `Reason::Forbidden` for certificate revocation, peer withdrawal, or
   `kixel: false` tunnel revocation.
3. **Client JWT `Grant::metadata` (`jti`) and `Grant::publish.exclude_hidden`:**
   stamp `{"jti": <token_id>}` into `grant.metadata` when a verified client JWT
   carries `claims.id` (enabling `moq-net` `N:1` `PUSH` `Offer::epoch`
   replacement across reconnects and stable caller attribution on `DIAL`/`PUSH`),
   and populate `grant.publish.exclude_hidden` for non-hidden client JWT
   publish prefixes (blocking wildcard `publish: [""]` clients from spoofing
   `.kixel/...` or `.stats/...` while still permitting explicit dot-prefixed
   publish grants such as `publish: [".kixel/node/<id>"]`).
4. **Structured admission refusal `Reason`s (`policy.rs`):** map expired JWTs,
   malformed credentials, and authorization denials to
   `moq_auth::refusal::Reason::{Expired, Malformed, Forbidden}` instead of
   collapsing every refusal to `Reason::Refused`.

Non-goals: reserving `.kixel/` from client/peer `subscribe` grants (owned by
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

- **Update peer scopes in place when `rules.kixel == true`, use
  `Reason::Reconnect` on `peer.root` changes, and preserve
  `moq_auth::refusal::Reason::{Expired, Malformed, Forbidden}`.** ✅ Verified
  in `moq-relay/src/auth/refresh.rs:785-809` that `Change::Grant` updates
  `publish`, `subscribe`, `dial`, `accept`, `push`, `listen`, `expires`,
  `tier`, `label`, `publisher`, `metadata`, and bitrate caps live on both MoQ
  and `Handle::Link` sessions.

Implementation guidance:

1. **Extend `rattle/kixel_policy` lease actions and proofs (`engine.rt`,
   `specs/Lib.antt`):**
   - Evolve `Action` in `rattle/kixel_policy/src/engine.rt` so `replace_rules`
     distinguishes:
     - in-place update (`Action::Update(Grant)` or equivalent carrying updated
       `publish`, `subscribe`, `directions`, and `expires`) when the peer cert
       remains valid, `peer.root == lease.root`, and (when `rules.kixel == false`)
       the existing lease holds no active tunnel/push directions;
     - graceful reconnect (`Action::Reconnect`) when the peer cert remains
       valid (and no `kixel: false` tunnel violation occurred) but `peer.root`
       changed;
     - hard revoke (`Action::Revoke`) when the cert is revoked, expired, or
       removed, or when `rules.kixel == false` and the lease still holds
       nonempty tunnel/push directions (preserving `#53`'s fail-closed
       guarantee from [policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)).
   - Strengthen `specs/Lib.antt` so every `Action::Update` proves `Bounded`,
     `Clear`, `peer.root == lease.root`, `rules.kixel == false => Disabled`,
     and exact equality between the returned scopes and the new peer's
     effective scopes. Regenerate via `just mir` and verify via `just rattle`.
2. **Wire live updates, `Reconnect`, metadata, `exclude_hidden`, and refusal
   reasons (`crates/kixel/src/policy.rs`):**
   - In `Policy::replace`, apply in-place grant updates via
     `handle.producer.update(grant)` whenever any grant field changed, revoke
     with `Reason::Reconnect` on `Action::Reconnect`, and revoke with
     `Reason::Forbidden` on `Action::Revoke`.
   - In client JWT admission, when `claims.id` is `Some(id)`, populate
     `grant.metadata.insert("jti".into(), id.to_string())` (never use
     per-connection `request.id`, which changes on reconnect and would defeat
     `Offer::epoch` replacement).
   - For client JWT `publish`, add every non-hidden prefix in
     `grant.publish.path` (`!prefix.is_hidden()`) to
     `grant.publish.exclude_hidden`, leaving explicit hidden prefixes like
     `".kixel/node/edge"` unblocked. Update any `"wide"` token test in
     `crates/kixel/src/control/test/reports.rs` that previously published
     `.kixel/node/ghost` under `publish: [""]` to assert refusal for wildcard
     tokens and verify explicit `.kixel/node/...` grants still work.
   - Map `VerifyingSet::verify` errors (`moq_auth::Error::TokenExpired` ->
     `Reason::Expired`, malformed JWT/UTF-8/kind/duplicate/mismatch ->
     `Reason::Malformed`, revoked/unknown/path/no-keys -> `Reason::Forbidden`)
     into `moq_auth::Refusal` on `moq_relay::auth::Error::Refused`.
3. **Real-node integration and refusal tests (`crates/kixel/src/policy/test.rs`,
   `crates/kixel/src/integration/`):**
   - **Live peer scope update:** change a connected mTLS peer's `publish`,
     `subscribe`, `dial`, `accept`, `push`, and `listen` scopes while
     `kixel == true`; verify the peer's connection ID stays unchanged while
     newly added scopes immediately succeed and removed scopes are immediately
     refused. Verify `kixel: false` with active tunnel scopes still revokes
     with `Forbidden`.
   - **Graceful `Reconnect` vs `Forbidden`:** verify changing `peer.root`
     triggers GOAWAY drain (`Reconnect`) while cert revocation triggers
     `Unauthorized`/`Forbidden`.
   - **Client JWT `jti` metadata:** verify a JWT client with `jti` replaces an
     active `N:1` `PUSH` stream across reconnect via `Offer::epoch` and exposes
     `metadata["jti"]` to a `DIAL`/`PUSH` acceptor, while a JWT without `jti`
     sends empty metadata.
   - **Hidden-publish exclusion:** verify a wildcard `publish: [""]` client JWT
     is refused when publishing `.kixel/node/spoof` or `.stats/node`, while
     both explicit `root: "org", publish: [".kixel/node/edge"]` and
     root-scoped `root: "org/.kixel/node/edge", publish: [""]` JWTs succeed
     (and verify the wildcard refusal test fails if `exclude_hidden` is
     removed).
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
- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - adds client JWT `dial`/`accept` grants alongside `policy.rs` and `rattle/kixel_policy/src/client.rt`
- [Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - reserves `.kixel/` on subscribe grants and updates `control/test/reports.rs`
- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends remaining `rattle/kixel_policy` AnTT proofs
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits live peer grant updates, `jti` metadata, and hidden-publish exclusion
