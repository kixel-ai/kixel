# [XS] Toggle kixel services at runtime without rebuilding Relay

## Goal

Adopt `moq-relay`'s runtime `kixel` service toggle
([moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268)) in
`crates/kixel/src/control.rs` so flipping `snapshot.kixel` between `true` and
`false` enables or disables local proxies, `1:1` tunnels/flows, and `N:1`
push/listen in place without draining and rebuilding the entire `Relay`
generation — keeping live MoQ pub/sub viewers, publishers, in-network cache,
mTLS peer links, and node telemetry uninterrupted.

Non-goals: weakening `kixel_policy`'s fail-closed tunnel revocation on
`kixel: false` (proven independently in
[policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)).

## Plan

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) lands.
2. **Replace relay-generation rebuilds with in-place toggling
   (`crates/kixel/src/control.rs`):**
   - Remove the outer relay-rebuild loop in `serve()` that tears down `Relay`,
     withdraws all dials, and retires telemetry when `incoming.kixel != enabled`.
   - Toggle `Relay`'s runtime `kixel` handle in place, stopping local
     `--expose`/`--dial` proxy tasks when `kixel` flips `true -> false` and
     spawning them again when `kixel` flips `false -> true`.
   - Continue calling `node.policy.replace(rules)` so `kixel_policy` revokes
     tunnel/push scopes fail-closed when `kixel` is `false`.
3. **End-to-end real-node tests (`crates/kixel/src/control/test.rs`,
   `crates/kixel/src/control/test/reports.rs`):**
   - Verify flipping `snapshot.kixel` `true -> false -> true` closes active
     TCP/UDP proxies and refuses new tunnel/push admissions while keeping an
     active MoQ pub/sub viewer/publisher, mTLS peer link, and `totals.json`
     telemetry stream uninterrupted (updating
     `reports_survive_token_refresh_and_relay_rebuild` in
     `crates/kixel/src/control/test/reports.rs` to assert continuity rather
     than relay restart).
   - Verify tunnel/push refusal tests while `kixel == false` fail if the guard
     is removed.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check`.

## Hosts

- linux - runs `just ci` and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) adds a runtime `kixel` enable/disable toggle on `moq_relay::Relay` / `Cluster` without rebuilding the relay. Check: `moq_relay` on `moq-dev/moq` `main` exposes a runtime toggle that closes/re-enables `kixel` services while preserving MoQ pub/sub sessions.

## Related

- [Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled](/quest/m2/policy-kixel-off-revocation.md) - proves fail-closed `kixel: false` revocation in `rattle/kixel_policy`
- [Align MoQ upstream priority, standby failover defaults, implementation tag, and two-phase drain](/quest/m2/moq-routing-and-relay-lifecycle.md) - adopts `Builder::with_cluster_shutdown` two-phase drain in `control.rs`
