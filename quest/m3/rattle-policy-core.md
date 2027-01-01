# [M] Rewrite admission policy and peer lease engine into proven Rattle crate kixel_policy

## Goal

Rewrite the admission policy and live mTLS peer lease state machine in
`crates/kixel/src/policy.rs` (`Policy`, `Rules`, `ActiveLease`, `wire_expiry`,
`Policy::replace`, mTLS leaf/chain verification and revocation, and client JWT
`setup`/`query`/`attached` token consistency and directional scope projection)
into a proven single-owner sans-IO `#![never_panics]` `#![total]` Rattle crate
(`rattle/kixel_policy`), wire `crates/kixel/src/policy.rs` onto its `mir2rs`
output, and delete the replaced hand-written Rust decision logic while keeping
`policy/test.rs` and all real-node integration tests green.

Non-goals: replacing `moq_relay::auth::Admissions` or `moq_auth::VerifyingSet`
cryptographic JWT signature verification in Rust yet (the thin adapter passes
verified JWT claims and handles `moq_auth::lease::Producer` updates until Wave
2).

## Plan

1. **Design a single-owner sans-IO policy engine (`rattle/kixel_policy/src/`):**
   - Model `PolicyEngine` with explicit `now` wall-clock timestamps (zero
     ambient clock reads):
     - `admit_peer(tls_leaf, tls_chain, tls_expires, has_client_creds)` ->
       allocates a tracked lease ID + grant (`publish`, `subscribe`,
       `push`/`listen`/`dial`/`accept` gated by `rules.kixel`, `Link::Peer`,
       `tier`, `wire_expiry`-clamped deadline) or structured refusal reason.
     - `admit_client(attached, setup_token, query_str, verified_claims, path)`
       -> validates single `jwt` query param (percent-decoded), UTF-8 /
       `OUT_OF_BAND` setup token, exact equality when both are present,
       required attached token on refresh, and projects `publish`/`subscribe`
       (including `claims.publish.rate` and `claims.subscribe.rate`, plus
       `push`/`listen` and `dial`/`accept` when `m2/client-jwt-tunnels.md` is
       active, strictly gated by `rules.kixel`) and `claims.expires`.
     - `replace_rules(new_rules, now, live_lease_ids)` -> returns the exact
       list of `(lease_id, Action::Revoke | Action::Renew(expires))` events,
       revoking any active lease whose chain intersects `revoked`, whose peer
       ID vanished, whose leaf was withdrawn before `original_expiry`, whose
       `root`/`dial`/`accept`/`push`/`listen` scopes changed, or whose deadline
       vanished, and renewing unchanged live leases to their new deadline.
   - Reuse `rattle/kixel_hash` for leaf/chain normalization and align prefix
     types with `moq_auth` / `kixel_net`.
2. **Prove security and isolation theorems in AnTT (`rattle/kixel_policy/specs/`, `proofs/`):**
   - **Revocation soundness:** no certificate whose leaf or chain intersects
     `rules.revoked` is ever admitted, and `replace_rules` emits `Action::Revoke`
     for every active lease whose chain intersects `new_rules.revoked` or whose
     still-valid leaf is removed from its peer's allowlist.
   - **Credential separation:** any mTLS peer request carrying `attached`, a
     setup token, or a `jwt` query parameter is unconditionally refused; client
     JWT admissions never yield `Link::Peer` or peer-only grants.
   - **`kixel = false` fail-closed:** whenever `rules.kixel == false`, every
     admitted grant (peer or client) has empty `dial`, `accept`, `push`, and
     `listen` prefixes.
   - **Expiry bound:** `wire_expiry` always stays `<= i64::MAX` ns from
     `UNIX_EPOCH` without arithmetic overflow.
3. **Wire `crates/kixel/src/policy.rs` onto `mir2rs` and verify:**
   - Reduce `crates/kixel/src/policy.rs` to a thin mutex/lease-handle adapter
     around `kixel_policy` (`admit_loop`, `VerifyingSet::verify`, and applying
     returned `Revoke`/`Renew` actions to `moq_auth::lease::Producer` handles).
   - Keep `crates/kixel/src/policy/test.rs` (including property tests) and
     real-node mTLS revocation/JWT refusal tests passing, add a unit test
     asserting `claims.publish.rate` and `claims.subscribe.rate` propagate into
     the admitted grant (verifying the test fails if rate propagation is
     removed), run `snek prove --write` + `snek upload` + `snek rs materialize`,
     and verify refusal tests fail if their Rattle guards are removed.

Tests: `snek prove --check kixel_policy`, `snek upload --check`, and `just ci`.

## Required

- [Set up snek and rattle workspace scaffolding with a first proven mir2rs crate](/quest/m3/snek-workspace-setup.md) - provides `snek.toml`, `rattle/kixel_hash`, and `mir2rs` build wiring

## Related

- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - adds client JWT `dial`/`accept` grants to `policy.rs` (carry directly into `kixel_policy` if already landed, or leave clean slots ready for it)
- [moq-dev/moq#13783](https://github.com/moq-dev/moq/issues/13783) - `moq_auth` Rattle graduation in `moq-dev/moq`
