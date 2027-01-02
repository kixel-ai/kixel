# [S] Isolate .kixel node reports from wildcard client and mTLS peer subscriptions

## Goal

Close the remaining upstream-dependent wildcard and mesh-peer `.kixel` report
read path before `v0.1.0`, so neither a public JWT client (including wildcard
`subscribe: [""]`) nor an mTLS peer — in **either** direction (accepted inbound
or dialed outbound) — can explicitly `request()` `<uplink_root>/.kixel/node/<id>`
across both empty and non-empty uplink roots, while control uplinks keep
receiving live totals and authorized uplink JWTs keep publishing
`.kixel/node/<id>`.

Non-goals: control-plane reliability, non-fatal report fixes, `#56`, and the
local `rattle/kixel_policy` explicit `.kixel` subscribe reservation (built now
in
[control-reliability-and-report-isolation.md](/quest/m1/control-reliability-and-report-isolation.md));
blocking non-`.kixel` hidden routes between static mTLS peers (static nodes
collect and publish no node reports); replacing hand-rolled `control/report.rs`
with `moq_stats::Producer` and `Peer::with_mount_exact` (deferred to
[adopt-moq-stats-producer.md](/quest/m2/adopt-moq-stats-producer.md)).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`
and [PR #58 comment](https://github.com/kixel-ai/kixel/pull/58#issuecomment-8300293649)):

- **Split upstream-dependent wildcard client and mTLS peer `.kixel` subscribe
  isolation into its own `m1` quest waiting on `moq-dev/moq#15265` and keep it
  `Required` by `release-v0-1-0.md`.** ✅ Unblocks everything in
  `control-reliability-and-report-isolation.md` that needs no upstream change
  while still preventing `v0.1.0` from shipping with readable node reports
  (rejected: shipping `v0.1.0` without isolation; holding the entire control
  reliability quest on `moq#15265`; relying on `announced()` discovery hiding
  and `node_id` obscurity).

Implementation guidance:

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) lands
     both `Grant::subscribe.exclude_hidden` (inbound accepted sessions) and
     `Peer::with_export_exclude_hidden` (outbound dialed peer links) in
     `moq-auth` and `moq-relay`.
2. **Wire hidden-segment subscribe/export exclusions for clients and both peer
   directions (`crates/kixel/src/policy.rs`,
   `crates/kixel/src/control/snapshot.rs`):**
   - Verified on pinned `moq-dev/moq` (`eab0fa3`): `RouteOptions::hidden()`
     only defers visibility until `Route::announce()`, `.`-prefixed paths only
     suppress `announced()` discovery (`origin::Consumer::discovery(false)`),
     top-level `origin::Consumer::exclude(".kixel")` misses non-empty uplink
     roots (`project/.kixel/node/edge`), and outbound dialed peers bypass
     `policy.rs` completely (scoped by `PeerScope::granted` in
     `moq-relay/src/cluster/dial.rs:907-913` where absent `export` offers the
     whole origin with hidden routes on).
   - **Client JWTs (`policy.rs`):** for every client JWT whose `subscribe`
     carries no explicit hidden prefix, set a **constant
     `Grant::subscribe.exclude_hidden = [""]`** (never derived per subscribe
     prefix, so in-band JWT refreshes widening `subscribe: ["cam"]` ->
     `["cam", "mic"]` do not change `exclude_hidden` and fail
     `moq-relay/src/auth/refresh.rs:434`). When a client JWT mixes non-hidden
     prefixes with an explicit non-`.kixel` hidden prefix, exclude only the
     non-hidden prefixes (noting that switching to or from a token with
     explicit hidden prefixes reconnects).
   - **Accepted control-mode mTLS peers (`policy.rs`):** in control mode
     (where node reports exist and every peer subscribes to `Prefixes::all()`),
     set a **constant `Grant::subscribe.exclude_hidden = [""]`** on accepted
     peer grants so live peer `subscribe` updates in
     [live-peer-grants-and-client-metadata.md](/quest/m2/live-peer-grants-and-client-metadata.md)
     never mutate `exclude_hidden`. Leave static mTLS peers (which have no node
     reports) unblocked for non-`.kixel` user hidden routes (explicit `.kixel`
     subscribe entries are already refused by `rattle/kixel_policy`).
   - **Dialed control-mode mTLS peers (`control/snapshot.rs`):** on every
     non-upstream local `Peer` built in `Snapshot::plan`, call
     `.with_export_exclude_hidden([""])` (while leaving upstream `Peer` links
     unexcluded so control uplinks still receive `<root>/.kixel/node/<id>`).
3. **End-to-end real-node refusal and refresh tests
   (`crates/kixel/src/control/test/reports.rs`,
   `crates/kixel/src/policy/test.rs`):**
   - Test **both** empty uplink root (`.kixel/node/<id>`) and non-empty uplink
     root (`project/.kixel/node/<id>`) across **all three** unauthorized reader
     paths:
     1. a root-level (`root: ""`) wildcard public JWT client
        (`subscribe: [""]`),
     2. an **accepted** mTLS peer (peer B dials node A, then B requests
        `<root>/.kixel/node/a`), and
     3. a **dialed** mTLS peer (node A dials peer B, then B requests
        `<root>/.kixel/node/a` over the session A dialed).
     Assert every request is refused with `Unauthorized` while the upstream
     still receives live totals (updating the peer visibility assertions in
     `control/test/reports.rs:209,262`).
   - Add an in-band JWT refresh test widening `subscribe: ["cam"]` ->
     `["cam", "mic"]` verifying the refresh succeeds in place without closing
     the session.
   - Verify each refusal test fails if its guard (`Grant::subscribe.exclude_hidden`
     or `Peer::with_export_exclude_hidden`) is removed.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check`.

## Hosts

- linux - runs `just ci` and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) adds `Grant::subscribe.exclude_hidden` (inbound accepted sessions) and `Peer::with_export_exclude_hidden` (outbound dialed peers), blocking any `.`-prefixed segment at any depth below non-hidden prefixes on explicit `request()` (mirroring `Publish::exclude_hidden`). Check: `moq_auth::Grant::subscribe` and `moq_relay::cluster::Peer` on `moq-dev/moq` `main` enforce hidden-segment exclusion on explicit `request("project/.kixel/node/edge")` from both a `root: ""` wildcard client and an mTLS peer in either dial direction with `Unauthorized`.

## Related

- [Fix control-plane reliability bugs, align pull telemetry, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - sibling `m1` quest landing the local `rattle/kixel_policy` `.kixel` reservation, non-fatal pull telemetry, control-plane fixes, and `#56`
- [Adopt totals-only moq_stats::Producer and single mounted report broadcast](/quest/m2/adopt-moq-stats-producer.md) - relies on this `.kixel/` isolation for its `.kixel/self/node/<id>` internal report path
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - adds `Grant::publish.exclude_hidden` on wildcard client JWTs with matching constant-exclusion in-band refresh semantics
- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends `kixel_policy`'s remaining AnTT theorems
