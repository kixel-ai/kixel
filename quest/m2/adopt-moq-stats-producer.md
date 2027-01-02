# [S] Adopt totals-only moq_stats::Producer and single mounted report broadcast

## Goal

Replace `kixel`'s hand-rolled `crates/kixel/src/control/report.rs` publisher
with upstream totals-only `moq_stats::Producer` backed by a tier-preserving
aggregate `moq_net::stats::Registry` and a single internal report broadcast
mounted read-only onto each control uplink via `Peer::with_mount_exact` —
eliminating duplicated per-uplink broadcasts, eliminating self-metering of node
telemetry across dynamic uplink roots, and deleting parallel `moq-json`
snapshot plumbing.

Non-goals: changing the external `<root>/.kixel/node/<id>` `totals.json`
pull contract; switching node telemetry to `N:1` `PUSH`/`LISTEN`.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit):

- **Keep pull telemetry (`<root>/.kixel/node/<id>`) and replace hand-rolled
  `control/report.rs` with upstream totals-only `moq_stats::Producer` + single
  mounted broadcast + mount-target stats exclusion once upstream lands.** ✅
  Deletes duplicated `moq-json` snapshot/refresh/drain code, stops billing
  telemetry bytes into `"cluster"` traffic counters, and publishes one internal
  broadcast regardless of how many uplinks a snapshot configures (rejected:
  maintaining a parallel custom reporter forever; switching telemetry to
  `PUSH`/`LISTEN`).

Implementation guidance:

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) and
     [moq-dev/moq#15266](https://github.com/moq-dev/moq/issues/15266) land.
2. **Switch to tier-preserving aggregate registry + single totals-only
   `moq_stats::Producer` (`control/report.rs`, `control.rs`,
   `control/snapshot.rs`):**
   - Replace `report::registry()`'s `Storage::Full` +
     `with_max_entries_per_prefix(0)` with the upstream tier-preserving
     aggregate registry excluding the reserved internal report prefix
     `.kixel/self`.
   - Run one totals-only `moq_stats::Producer` per relay generation at
     `.kixel/self/node/<id>` (placed directly beneath `.kixel/` so it is
     automatically covered by
     [control-reliability-and-report-isolation.md](/quest/m1/control-reliability-and-report-isolation.md)'s
     `.kixel` AnTT reservation and
     [isolate-kixel-node-reports.md](/quest/m1/isolate-kixel-node-reports.md)'s
     `Grant::subscribe.exclude_hidden` / `Peer::with_export_exclude_hidden`
     without adding a separate access guard), coordinated with
     `Relay::accepted_left()` and `moq_stats::Producer::finish()` on graceful
     drain.
   - In `crates/kixel/src/control/snapshot.rs`, mount that single internal
     broadcast read-only onto every control uplink `Peer` at exact path
     `.kixel/node/<id>` via `Peer::with_mount_exact(format!(".kixel/node/{id}"), format!(".kixel/self/node/{id}"))`
     (disjoint from `.kixel/node/<id>` even when an uplink root is `""`).
   - Delete the hand-rolled `Reporter` / `Report` / `totals()` / `timestamp()`
     code in `crates/kixel/src/control/report.rs`.
3. **End-to-end real-node tests (`crates/kixel/src/control/test/reports.rs`):**
   - Verify a node with multiple uplinks announces `<root>/.kixel/node/<id>`
     and serves all uplinks from one internal broadcast with no per-uplink
     duplicate routes on `cluster.origin`.
   - Verify serving `totals.json` to an active uplink does not increment
     `cluster.publisher.{bytes, frames, groups}` or
     `cluster.sessions.sent_bytes` on an idle node (driving real client/peer
     traffic wherever tests assert counter advances).
   - Verify `Peer::with_mount_exact` refuses suffix requests such as
     `<root>/.kixel/node/<id>/extra` with `Unauthorized`, and verify wildcard
     clients and mTLS peers remain refused on both `<root>/.kixel/node/<id>`
     and `.kixel/self/node/<id>` (verifying refusal tests fail if guards are
     removed).

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check`.

## Hosts

- linux - runs `just ci` and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) adds `Peer::with_mount_exact`. Check: `moq_relay::cluster::Peer` on `moq-dev/moq` `main` exposes `with_mount_exact`.
- moq-dev/moq: [moq-dev/moq#15266](https://github.com/moq-dev/moq/issues/15266) adds mount-target stats exclusion, a tier-preserving aggregate `Registry`, and totals-only `moq_stats::Producer`. Check: `moq_stats::Producer` on `moq-dev/moq` `main` supports totals-only mode with a tier-preserving aggregate registry and excludes mounted report egress.

## Related

- [Fix control-plane reliability bugs, align pull telemetry, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - lands immediate `v0.1.0` pull-telemetry fixes
- [Isolate .kixel node reports from client and peer subscriptions](/quest/m1/isolate-kixel-node-reports.md) - lands `.kixel/` subscribe isolation covering `.kixel/self/node/<id>`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - carries single-mounted totals-only telemetry into Wave 2
