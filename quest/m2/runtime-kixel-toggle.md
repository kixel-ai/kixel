# [S] Toggle kixel services at runtime without rebuilding Relay or redialing uplinks

## Goal

Adopt `moq-relay`'s runtime `kixel` service toggle and in-place dialed-link
scope updates ([moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268))
in `crates/kixel/src/control.rs` so flipping `snapshot.kixel` between `true`
and `false` enables or disables local proxies, `1:1` tunnels/flows, and `N:1`
push/listen in place without draining and rebuilding `Relay` or redialing
peer links and uplinks — keeping live public MoQ pub/sub viewers/publishers,
the in-network cache, dialed peer links and uplinks, `totals.json` telemetry,
and accepted peer sessions without tunnel scopes uninterrupted.

Non-goals: weakening or overriding `kixel_policy`'s proven fail-closed
revocation of accepted peer leases that still hold active tunnel/push scopes
when `rules.kixel` flips `true -> false` (owned by
[policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md);
those accepted peers reconnect cleanly with empty tunnel scopes rather than
staying on the pre-flip lease).

## Plan

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) lands
     both the runtime `kixel` service toggle and in-place `kixel` scope updates
     on live dialed cluster links (without `DialTarget::same_rights` in
     `moq-relay/src/cluster/dial.rs:55-57` canceling and redialing the peer
     link or uplink when `dial`/`accept`/`push`/`listen` scopes change).
2. **Replace relay-generation rebuilds with in-place toggling
   (`crates/kixel/src/control.rs`, `crates/kixel/src/main.rs`):**
   - Remove `incoming.kixel != enabled` as a rebuild trigger in `serve()`.
     Retain the relay rebuild when the last active mesh CA disappears or
     trust returns.
   - Decouple proxy tasks from `run_node`'s node-scoped `JoinSet` in
     `crates/kixel/src/main.rs:73-80` (where any task exit calls
     `trigger.start()` and drains the whole relay): run control-mode proxies in
     their own stoppable task set / cancellation scope so intentionally
     stopping `--expose`/`--dial` proxy tasks on `kixel: false` cleanly closes
     proxy listeners and workers without triggering relay drain (while
     unexpected fatal proxy errors still fail the node cleanly).
   - Toggle `Relay`'s runtime `kixel` handle in place, stopping local
     `--expose`/`--dial` proxy tasks when `kixel` flips `true -> false` and
     spawning them again when `kixel` flips `false -> true`.
   - Continue calling `node.policy.replace_at(rules, plan_now)` unchanged so `kixel_policy`
     keeps its proven `#53` fail-closed behavior: accepted peers with empty
     tunnel scopes renew in place, while accepted peers holding nonempty tunnel
     scopes are revoked with `Forbidden` and reconnect cleanly under the new
     rules.
3. **End-to-end real-node tests (`crates/kixel/src/control/test.rs`,
   `crates/kixel/src/control/test/reports.rs`):**
   - Verify flipping `snapshot.kixel` `true -> false -> true` closes active
     TCP/UDP proxies and refuses new tunnel/push admissions while keeping an
     active public MoQ pub/sub viewer/publisher, dialed peer links (including
     peers whose tunnel scopes toggle on/off), the dialed uplink connection ID,
     and the `totals.json` telemetry stream uninterrupted (updating
     `reports_survive_token_refresh_and_relay_rebuild` in
     `crates/kixel/src/control/test/reports.rs` to assert continuity rather
     than relay restart).
   - Verify an accepted peer that held active tunnel scopes is revoked on
     `kixel: false` (preserving `#53`) and reconnects cleanly with pub/sub
     only, while tunnel/push refusal tests fail if the guard is removed.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check`.

## Hosts

- linux - runs `just ci` and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15268](https://github.com/moq-dev/moq/issues/15268) adds a runtime `kixel` enable/disable toggle on `moq_relay::Relay` / `Cluster` AND supports updating dialed `Peer` `dial`/`accept`/`push`/`listen` scopes in place without `DialTarget::same_rights` canceling and redialing the link. Check: `moq_relay` on `moq-dev/moq` `main` toggles `kixel` and updates dialed-link `kixel` scopes in place while preserving MoQ pub/sub sessions, dialed peer links, and uplinks.

## Related

- [Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled](/quest/m2/policy-kixel-off-revocation.md) - proves fail-closed `kixel: false` revocation in `rattle/kixel_policy`, preserved by this quest
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - introduces `Action::Update` in-place accepted peer grant updates when `kixel == true`
- [Align MoQ upstream priority, standby failover defaults, implementation tag, and two-phase drain](/quest/m2/moq-routing-and-relay-lifecycle.md) - adopts `Builder::with_cluster_shutdown` two-phase drain in `control.rs`
