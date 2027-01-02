# [S] Toggle kixel services at runtime without rebuilding Relay or redialing links

## Goal

Adopt `moq-relay`'s runtime `kixel` service toggle and in-place dialed-link
scope updates ([moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268))
across `crates/kixel/src/control.rs` and `rattle/kixel_policy` so flipping
`snapshot.kixel` between `true` and `false` enables or disables local proxies,
`1:1` tunnels/flows, and `N:1` push/listen in place without draining and
rebuilding `Relay` or redialing peer links and uplinks — keeping live MoQ
pub/sub viewers, publishers, in-network cache, mTLS peer links, uplinks, and
node telemetry uninterrupted.

Non-goals: weakening `kixel_policy`'s fail-closed invariant that no active
session retains `dial`/`accept`/`push`/`listen` grants when `rules.kixel == false`
(proven in AnTT).

## Plan

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) lands
     both the runtime `kixel` service toggle and in-place `kixel` scope updates
     on live dialed cluster links (without `DialTarget::same_rights` in
     `moq-relay/src/cluster/dial.rs:55-57` canceling and redialing the peer
     link or uplink when `dial`/`accept`/`push`/`listen` scopes change).
2. **Replace relay-generation rebuilds with in-place toggling
   (`crates/kixel/src/control.rs`, `rattle/kixel_policy`):**
   - Remove the outer relay-rebuild loop in `serve()` that tears down `Relay`,
     withdraws all dials, and retires telemetry when `incoming.kixel != enabled`.
   - Toggle `Relay`'s runtime `kixel` handle in place, stopping local
     `--expose`/`--dial` proxy tasks when `kixel` flips `true -> false` and
     spawning them again when `kixel` flips `false -> true`.
   - Update `rattle/kixel_policy/src/engine.rt` and `specs/Lib.antt` (building
     on [live-peer-grants-and-client-metadata.md](/quest/m2/live-peer-grants-and-client-metadata.md)
     and [policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)):
     when `rules.kixel` flips `true -> false` for an accepted peer whose cert
     remains valid, `peer.root == lease.root`, and `publish`/`subscribe` remain
     non-empty, return an in-place grant update setting `dial`/`accept`/`push`/`listen`
     to empty (with AnTT proof that `rules.kixel == false => Disabled(returned_grant.directions)`)
     instead of terminating the entire mTLS peer session, while `moq-relay`'s
     runtime toggle closes active tunnel/flow/push sessions in place. Keep
     revoking with `Forbidden` if the peer has no remaining `publish`/`subscribe`
     access or its cert is revoked/expired. Run `just mir` and `just rattle`.
3. **End-to-end real-node tests (`crates/kixel/src/control/test.rs`,
   `crates/kixel/src/control/test/reports.rs`):**
   - Verify flipping `snapshot.kixel` `true -> false -> true` on a node with
     configured peer and uplink tunnel/push scopes closes active TCP/UDP
     proxies and refuses new tunnel/push admissions while keeping an active MoQ
     pub/sub viewer/publisher, both accepted and dialed mTLS peer links, the
     uplink connection ID, and the `totals.json` telemetry stream uninterrupted
     (updating `reports_survive_token_refresh_and_relay_rebuild` in
     `crates/kixel/src/control/test/reports.rs` to assert continuity rather
     than relay restart).
   - Verify tunnel/push refusal tests while `kixel == false` fail if the guard
     is removed.

Tests: `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`, and
native Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) adds a runtime `kixel` enable/disable toggle on `moq_relay::Relay` / `Cluster` AND supports updating dialed `Peer` `dial`/`accept`/`push`/`listen` scopes in place without `DialTarget::same_rights` canceling and redialing the link. Check: `moq_relay` on `moq-dev/moq` `main` toggles `kixel` and updates dialed-link `kixel` scopes in place while preserving MoQ pub/sub sessions, peer links, and uplinks.

## Related

- [Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled](/quest/m2/policy-kixel-off-revocation.md) - proves fail-closed `kixel: false` normalization in `rattle/kixel_policy`
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - introduces `Action::Update` in-place peer grant updates in `rattle/kixel_policy` and `policy.rs`
- [Align MoQ upstream priority, standby failover defaults, implementation tag, and two-phase drain](/quest/m2/moq-routing-and-relay-lifecycle.md) - adopts `Builder::with_cluster_shutdown` two-phase drain in `control.rs`
