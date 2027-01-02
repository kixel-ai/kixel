# [S] Isolate .kixel node reports from client and peer subscriptions

## Goal

Isolate `<root>/.kixel/node/<id>` node telemetry reports from public JWT
client and mTLS peer subscriptions across both empty and non-empty uplink
roots before `v0.1.0`, so only upstream/control links can subscribe to node
reports while authorized uplink JWTs keep publishing `.kixel/node/<id>`.

Non-goals: control-plane reliability, non-fatal report fixes, and `#56`
(built now in
[control-reliability-and-report-isolation.md](/quest/m1/control-reliability-and-report-isolation.md));
replacing hand-rolled `control/report.rs` with `moq_stats::Producer` and
`Peer::with_mount_exact` (deferred to
[adopt-moq-stats-producer.md](/quest/m2/adopt-moq-stats-producer.md)).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`
and [PR #58 comment](https://github.com/kixel-ai/kixel/pull/58#issuecomment-8300293649)):

- **Reserve `.kixel/` from public JWT client and mTLS peer subscribe grants
  (with AnTT proof plus upstream `Grant::subscribe.exclude_hidden`) and gate
  `v0.1.0` on it in its own `m1` quest waiting on `moq-dev/moq#15265`.** ✅
  Makes leaking internal node telemetry structurally unrepresentable for
  wildcard clients and mTLS peers across both empty and non-empty uplink roots
  without blocking the rest of `control-reliability-and-report-isolation.md`
  (rejected: shipping `v0.1.0` without isolation; holding the entire control
  reliability quest on `moq#15265`; relying on `announced()` discovery hiding
  and `node_id` obscurity).

Implementation guidance:

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) lands
     `Grant::subscribe.exclude_hidden` in `moq-auth` and `moq-relay`.
2. **Reserve `.kixel` in `rattle/kixel_policy` (with AnTT proof):**
   - Reject or strip any client JWT or mTLS peer **subscribe** root or prefix
     containing a `.kixel` path segment at **any** position (so explicit
     `.kixel/...` and `<root>/.kixel/...` subscribe grants are refused),
     without blocking authorized uplink JWT `publish` grants targeting
     `.kixel/node/<id>` (used by edge-to-hub deployments and
     `control/test/reports.rs:296-305`).
   - Prove the reservation in `rattle/kixel_policy/specs/Lib.antt`, regenerate
     via `just mir`, and verify with `just rattle`.
3. **Wire `Grant::subscribe.exclude_hidden` in `crates/kixel/src/policy.rs`:**
   - Verified on pinned `moq-dev/moq` (`eab0fa3`): `RouteOptions::hidden()`
     only defers visibility until `Route::announce()`, `.`-prefixed paths only
     suppress `announced()` discovery (`origin::Consumer::discovery(false)`),
     and top-level `origin::Consumer::exclude(".kixel")` only blocks
     `<grant_root>/.kixel`, leaving `<uplink_root>/.kixel/node/<id>` (such as
     `project/.kixel/node/edge`) readable to a `root: ""` wildcard client
     (`subscribe: [""]`) or an mTLS peer (`Prefixes::all()`).
   - Populate `Grant::subscribe.exclude_hidden` with a **constant `[""]`** on
     mTLS peer subscribe grants (never derived per subscribe prefix, so live
     accepted peer `subscribe` updates in
     [live-peer-grants-and-client-metadata.md](/quest/m2/live-peer-grants-and-client-metadata.md)
     never mutate `exclude_hidden` and trip credential termination in
     `moq-relay/src/auth/refresh.rs:434`), and populate
     `Grant::subscribe.exclude_hidden` for non-hidden client JWT subscribe
     prefixes. Because constant `[""]` withholds all dot-prefixed subscribe
     paths beneath mTLS peer grants even if explicitly listed in `subscribe`,
     reject explicit dot-prefixed `subscribe` entries on static peer configs at
     config load time (with a clear diagnostic) rather than silently granting
     nothing.
4. **End-to-end real-node refusal tests (`crates/kixel/src/control/test/reports.rs`,
   `crates/kixel/src/policy/test.rs`):**
   - Test **both** empty uplink root (`.kixel/node/<id>`) and non-empty uplink
     root (`project/.kixel/node/<id>`) where a root-level (`root: ""`)
     wildcard public JWT client (`subscribe: [""]`) and an mTLS peer
     (`Prefixes::all()`) explicitly `request()` the report and are refused with
     `Unauthorized`, while the upstream still receives live totals (updating
     the peer visibility assertions in `control/test/reports.rs:209,262`).
   - Verify each refusal test fails if its guard (`kixel_policy` reservation
     or `Grant::subscribe.exclude_hidden`) is removed.

Tests: `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`, and
native Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check` after `Cargo.lock` and `rattle/kixel_policy` updates

## Waiting

- moq-dev/moq: [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) adds `Grant::subscribe.exclude_hidden` (blocking any `.`-prefixed segment at any depth below non-hidden subscribe prefixes, mirroring `Publish::exclude_hidden`) and wires it into `moq-relay` so a root-level (`root: ""`) wildcard client (`subscribe: [""]`) or `Prefixes::all()` mTLS peer cannot explicitly `request()` `<uplink_root>/.kixel/node/<id>` even when `<uplink_root>` is non-empty. Check: `moq_auth::Grant::subscribe` on `moq-dev/moq` `main` supports hidden-segment exclusion below non-hidden prefixes and `moq-relay` refuses explicit `request("project/.kixel/node/edge")` from a `root: ""` wildcard subscriber with `Unauthorized`.

## Related

- [Fix control-plane reliability bugs, align pull telemetry, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - sibling `m1` quest covering non-fatal pull telemetry, control-plane fixes, and `#56`
- [Adopt totals-only moq_stats::Producer and single mounted report broadcast](/quest/m2/adopt-moq-stats-producer.md) - relies on this `.kixel/` isolation for its `.kixel/self/node/<id>` internal report path
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - adds `Grant::publish.exclude_hidden` on wildcard client JWTs and updates live peer `subscribe` scopes without mutating peer `subscribe.exclude_hidden`
- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends `kixel_policy`'s remaining AnTT theorems
