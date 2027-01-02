# [S] Align MoQ upstream priority, standby failover defaults, implementation tag, and two-phase drain

## Goal

Adopt the `moq-relay` routing and lifecycle primitives already present in
pinned `moq-dev/moq` so local mesh paths always outrank WAN upstreams, stalled
LAN peers fail over automatically, nodes identify themselves as `kixel` on the
wire, and graceful shutdown drains external listeners ahead of cluster peers:

1. **Upstream routing priority (`crates/kixel/src/config.rs`,
   `crates/kixel/src/control/snapshot.rs`):** demote every static and
   control-plane upstream link with `Peer::with_priority(-1)` so any reachable
   local mTLS mesh path (even 2+ hops) strictly beats a WAN upstream instead of
   tying at 2 hops or losing at 3 hops under `LOCAL_COST = 1` vs
   `UPSTREAM_COST = 2`.
2. **Standby failover default (`crates/kixel/src/config.rs`):** enable
   `cluster.standby` by default (`relay.cluster.standby.get_or_insert(true)`)
   while still allowing operators to opt out via `[cluster] standby = false`.
3. **Wire implementation token (`crates/kixel/src/main.rs`,
   `crates/kixel/src/control.rs`):** pass
   `Builder::with_implementation(format!("kixel/{}", env!("CARGO_PKG_VERSION")))`
   so peers and clients see `kixel/<version>` instead of `moq-relay/...`.
4. **Two-phase relay shutdown (`crates/kixel/src/main.rs`,
   `crates/kixel/src/control.rs`):** wire `Builder::with_cluster_shutdown(...)`
   so external public clients stop being admitted and drain ahead of cluster
   peer links, eliminating manual peer-drain ordering hazards.

Non-goals: changing `LOCAL_COST`/`UPSTREAM_COST` tie-breaking among peers of
equal priority; eliminating full `Relay` rebuilds on `snapshot.kixel` flips
(tracked in [runtime-kixel-toggle.md](/quest/m2/runtime-kixel-toggle.md)).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit):

- **Demote upstreams with `Peer::with_priority(-1)` AND enable
  `cluster.standby` by default (overridable via `[cluster] standby = false`).**
  ✅ Guarantees local LAN mesh paths of any hop count beat WAN upstreams and
  gives ~2 s standby failover out of the box while keeping `cost` ranking among
  multiple upstreams and an explicit opt-out for operators who want standby off
  (rejected: priority-only without default standby; keeping current cost-only
  `LOCAL_COST = 1` / `UPSTREAM_COST = 2` routing).

Agent decisions:

- **Set `Builder::with_implementation("kixel/<version>")` and adopt
  `Builder::with_cluster_shutdown(...)` in both static and control modes.** ✅
  Uses existing `moq-relay::Builder` hooks (`moq-relay/src/builder.rs:166,189`)
  for accurate wire diagnostics and cleaner external-before-cluster drain.

Implementation guidance:

1. **Upstream priority (`crates/kixel/src/config.rs`,
   `crates/kixel/src/control/snapshot.rs`):**
   - Call `.with_priority(-1)` on every upstream `Peer` constructed in both
     static config resolution and `Snapshot::plan` (alongside
     `.with_upstream(true)` and `.with_cost(...)`).
   - Preserve custom `[upstream]` `cost` values so operators can still rank
     multiple upstreams relative to one another within priority `-1`, while
     local mTLS peers keep default priority `0`.
2. **Standby default (`crates/kixel/src/config.rs`):**
   - In `Cli::resolve`, call `relay.cluster.standby.get_or_insert(true)` after
     loading the TOML/relay config so `standby` defaults to `true` when omitted
     but `[cluster] standby = false` is honored verbatim.
3. **Implementation token and two-phase drain (`crates/kixel/src/main.rs`,
   `crates/kixel/src/control.rs`):**
   - Switch static mode in `main.rs` from `moq_relay::Relay::load(relay)` to
     `moq_relay::Relay::builder(relay)` and apply `.with_implementation(...)`
     and `.with_cluster_shutdown(...)` in both `main.rs` and `control.rs`.
   - Keep the cluster shutdown trigger alive until fired: start the relay
     drain first (refusing new external connections immediately while peers
     keep serving draining external clients), then fire the cluster shutdown
     trigger once external sessions finish draining (or immediately on a
     second `SIGINT`/`SIGTERM` or fatal task exit) so `Relay::accepted_left()`
     and peer shutdown always complete promptly without stalling on an unfired
     trigger.
4. **End-to-end real-node tests (`crates/kixel/src/integration/`,
   `crates/kixel/src/config/test.rs`):**
   - **Multi-hop LAN beats WAN upstream:** construct a 3-hop local mTLS path
     (`A -> B -> C -> D`, cost 3, priority 0) alongside a direct 1-hop upstream
     (`A -> Upstream -> D`, cost 2, priority -1); assert no **media frames**
     cross the upstream (since default `standby` still opens a lightweight
     metadata probe on the backup route — or also run with `[cluster] standby = false`
     to assert zero upstream subscriptions), and verify the test fails if
     `.with_priority(-1)` is removed.
   - **Standby failover and override:** verify a subscriber fails over to a
     backup route when the primary local peer stalls/drops under default
     settings, and add a config test asserting default `standby == Some(true)`
     while `[cluster] standby = false` produces `Some(false)`.
   - **Wire implementation & two-phase drain:** verify a peer/client observes
     `kixel/<version>` in SETUP metadata, and verify external client admission
     is refused immediately at shutdown start while peer/uplink drain completes
     cleanly.

Tests: `just ci` (including new real-node integration tests).

## Related

- [Toggle kixel services at runtime without rebuilding Relay](/quest/m2/runtime-kixel-toggle.md) - removes full `Relay` rebuilds on `snapshot.kixel` flips in `control.rs`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits upstream priority, standby default, implementation token, and two-phase drain contracts
