# [M] Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration

## Goal

Fix the verified control-plane, stats-reporting, and documentation bugs audited
in PRs `#33` and `#42` before `v0.1.0`:

1. **Non-fatal, isolated, MoQ-aligned node reports (`control/report.rs`,
   `control.rs`, `rattle/kixel_policy`):** telemetry failures never terminate
   `serve()` or drop data-plane traffic; `<root>/.kixel/node/<id>` reports use
   `with_max_age(None)`, deltas with `Refresh::with_ratio(8)` + `poll_refresh()`,
   demand-driven initial publish, and clean `finish()` via `Relay::accepted_left()`
   on drain; and reports are isolated from public JWT client and mTLS peer
   subscriptions (only upstream/control links can subscribe to node reports,
   while authorized uplink JWTs keep publishing `.kixel/node/<id>`).
2. **Control-plane correctness (`control/snapshot.rs`, `control.rs`,
   `control/api.rs`, `control/lan.rs`):** eliminate wall-clock skew between
   `Snapshot::plan` and `Dials::apply`, preserve retired-CA issuer history when
   an expired leaf is relisted ([issue #56](https://github.com/kixel-ai/kixel/issues/56)),
   validate control upstream token root overlap, notify `roots` only after
   `snapshot.json`/`ca.pem` are durable on disk, classify oversize CSR responses
   cleanly, fix RFC 9110 `Content-Type` parsing, incrementally bound SSE chunk
   consumption, add suspend-safe renewal expiry checks, offline startup `/csr`
   backoff, an explicit LAN poll interval, and percent-decoded `node` ID
   handling.
3. **Pre-`v0.1.0` cleanup (`control/identity.rs`, `README.md`):** remove the
   pre-`v0.1.0` legacy `identity.json` migration path before `v0.1.0` freezes
   it, and correct `README.md`'s control-mode `[::]:4443` and VPN claims.

Non-goals: porting `control/` to Rattle (deferred to Wave 2 native Rattle);
resolving the LAN candidate-selection policy questions already tracked in
[issue #44](https://github.com/kixel-ai/kixel/issues/44) and
[issue #45](https://github.com/kixel-ai/kixel/issues/45).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Gate `v0.1.0` on fixing the verified control-plane/telemetry bugs and
  dropping pre-`v0.1.0` legacy `identity.json` migration.** ✅ Prevents
  shipping data-plane crashes on stats errors, false peer drops on expiry/NTP
  skew, torn CA/snapshot disk writes, and dead pre-v0.1.0 migration code
  (rejected: deferring to `m2`; leaving `identity.json` migration in `v0.1.0`).
- **Reserve `.kixel/` from public JWT client and mTLS peer subscribe grants in
  `kixel_policy` (with AnTT proof) so only upstream/control links can subscribe
  to node reports.** ✅ Makes leaking internal node telemetry structurally
  unrepresentable for clients and peers rather than relying on `announced()`
  discovery hiding and `node_id` obscurity (rejected: leaving reports
  subscribable on `cluster.origin`).

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit):

- **Keep pull telemetry (`<root>/.kixel/node/<id>`), fold the immediate
  `moq-net`/`moq-json` report fixes into this `m1` quest, and defer
  `moq_stats::Producer` + single-mounted broadcast cleanup to `m2`.** ✅ Ships
  accurate, low-overhead, non-aborting pull telemetry in `v0.1.0` without
  changing the control-panel contract or blocking `v0.1.0` on upstream
  `moq-stats` refactoring (rejected: switching node telemetry to `N:1`
  `PUSH`/`LISTEN`; deferring all report fixes to `m2`).

Implementation guidance:

1. **Non-fatal, MoQ-aligned telemetry (`crates/kixel/src/control/report.rs`,
   `control.rs`):**
   - Handle `Reporter::replace` and `Reporter::publish` errors by logging and
     backing off inside the reporter task instead of `?`-propagating out of
     `serve()`'s `tokio::select!` or `updates` loop.
   - Validate non-empty single-segment `id` in `report::path` (rejecting empty
     `id` and multi-segment `a/b`) and compute `totals(&self.registry)` /
     Deflate outside the `reports` mutex where practical.
   - Set `.with_max_age(None)` on `totals.json`'s `track::Info` (matching
     `moq-stats/src/produce.rs:536` so `track::Info::default()`'s
     `Some(Duration::ZERO)` does not immediately mark superseded 1 s groups
     stale).
   - Enable deltas (`with_deltas(true)`) with `track::Refresh::default().with_ratio(8)`
     and poll `snapshot::Producer::poll_refresh()` on publish so a watching
     dashboard stops opening 1 QUIC unidirectional stream per second and
     DEFLATE cross-frame dictionary compression takes effect.
   - Wake `Reporter::run` on subscriber demand transitions
     (`demand.poll_wanted_changed` or `broadcast::Producer::requests()`) in
     addition to the 1 s `INTERVAL` ticker so cold-start dashboards receive the
     first `totals.json` frame immediately instead of waiting up to 1 s.
   - On graceful drain in `control.rs`, coordinate with `Relay::accepted_left()`
     (`moq-relay/src/relay.rs:656`, bounded by the final drain deadline) —
     which waits for inbound accepted sessions (not outbound uplink dials) to
     leave while holding a `DrainGuard` — to perform a final drain and call
     `snapshot::Producer::finish()` on every report, then drop `DrainGuard`
     and `reports` so the uplink closes cleanly instead of retiring at
     `draining.started()` and aborting readers with `Error::Dropped`.
2. **Isolate `.kixel/` node reports (`rattle/kixel_policy`, `policy.rs`,
   `control/report.rs`, `control/snapshot.rs`):**
   - In `rattle/kixel_policy`, reserve the `.kixel` path segment at **any**
     position in client JWT and mTLS peer **subscribe** roots or prefixes with
     an AnTT theorem (so explicit `.kixel/...` and `<root>/.kixel/...`
     subscribe prefixes or roots are refused/stripped), without blocking
     authorized uplink JWT `publish` grants targeting `.kixel/node/<id>` (used
     by edge-to-hub deployments and `control/test/reports.rs:296-305`).
   - Verified on pinned `moq-dev/moq` (`eab0fa3`): `RouteOptions::hidden()` only
     defers visibility until `Route::announce()`, and `.`-prefixed paths only
     suppress `announced()` discovery (`origin::Consumer::discovery(false)`),
     not explicit `request("<root>/.kixel/node/<id>")`. Furthermore, top-level
     `origin::Consumer::exclude(".kixel")` only blocks `<grant_root>/.kixel`,
     leaving `<uplink_root>/.kixel/node/<id>` (such as `project/.kixel/node/edge`)
     readable to a `root: ""` wildcard client (`subscribe: [""]`) or an mTLS
     peer with `Prefixes::all()`. Bump `moq-dev/moq` (`just moq-bump`) once
     [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) lands
     `Grant::subscribe.exclude_hidden` (matching `Publish::exclude_hidden`,
     blocking any `.`-prefixed segment at any depth below non-hidden subscribe
     prefixes), and populate it on client JWT and mTLS peer subscribe grants so
     wildcard clients and peers are refused with `Unauthorized` on explicit
     `request()` for both empty and non-empty uplink roots.
   - Add real-node integration refusal tests covering **both** empty uplink
     root (`.kixel/node/<id>`) and non-empty uplink root
     (`project/.kixel/node/<id>`) where a root-level (`root: ""`) wildcard
     public JWT client (`subscribe: [""]`) and an mTLS peer (`Prefixes::all()`)
     explicitly request the report and are refused, while the upstream still
     receives live totals (updating the peer visibility assertions in
     `control/test/reports.rs:209,262` and verifying each refusal fails if the
     guard is removed).
3. **Fix `Snapshot::plan` and `Dials::apply` (`control/snapshot.rs`):**
   - Capture `now: Wall` once in `Snapshot::plan` and carry it in `Plan` for
     `Dials::apply` so NTP backward steps between `plan` and `apply` cannot
     turn a naturally expired leaf into a false withdrawal kill. Keep existing
     natural-expiry pin retention limited to live sessions whose peer still has
     a valid replacement certificate/deadline (never calling `cluster.connect`
     with an empty fingerprint list).
   - Fix [issue #56](https://github.com/kixel-ai/kixel/issues/56): when a live
     session's previously expired leaf is relisted in `Dials::apply`, union
     `pin.authorities` with `current.authorities` (updating `pin.expires = current.expires`)
     instead of overwriting `*pin = current.clone()` so retired-CA issuer
     history is never lost. Add the `relisting_an_expired_leaf_keeps_its_retired_issuer`
     regression test in `crates/kixel/src/control/test.rs` and verify it fails
     if the union is removed.
   - Validate each upstream's `token_root` against its uplink URL path
     (matching static config's `upstream_root` check).
4. **Fix control loop, SSE stream, and LAN poller (`control.rs`,
   `control/api.rs`, `control/lan.rs`):**
   - Move `roots.send_replace(incoming.mesh_ca.clone())` in `control.rs` to run
     *after* `snapshot.json` and `ca.pem` are durably written to disk (and
     after `dials.apply` succeeds) so renewal cannot publish a new-CA `leaf.pem`
     ahead of the matching `snapshot.json`.
   - Keep `Feed::read()`'s `InvalidSnapshot` wrapper so `Feed::recover`
     continues retrying unexpected EOFs cleanly (add a regression test for SSE
     EOF + reconnect), and classify oversize CSR responses cleanly instead of
     falling through to `"certificate verification failed"`.
   - Parse SSE `Content-Type` per RFC 9110 (`.trim().eq_ignore_ascii_case("text/event-stream")`)
     and consume incoming SSE chunks incrementally so an unfinished line and
     accumulated `data:` payload are each bounded to `MAX_DOCUMENT` without
     rejecting valid events that share a single transport chunk across a
     newline boundary.
   - Check wall-clock certificate renewal deadline on wake/poll ticks in
     `renew()` so OS suspend/hibernate cannot delay renewal past expiry; use
     initial backoff on offline startup renewal instead of `Duration::ZERO`;
     replace `moq_net::reconnect::Backoff::default().max.unwrap()` in `lan.rs`
     with an explicit `Duration::from_secs(5)` constant; and percent-decode the
     `node` path segment consistently in `Api::new`.
5. **Drop pre-`v0.1.0` `identity.json` migration and fix `README.md`:**
   - Delete legacy `identity.json` reading/renaming in `control/identity.rs`
     (keeping only PEM-addressed `identity-<sha256>.json`) and remove the
     legacy rollback paragraph from `README.md`.
   - Fix `README.md` to clarify that `--cluster-listen '[::]:4443'` in control
     mode enrolls an IPv6 ULA SAN (so IPv4 peers cannot satisfy mTLS SAN
     verification), note that full-tunnel VPN routes win route selection, and
     clean up the misplaced static `--peer` sentence.

Tests: real multi-node control tests covering non-fatal report error recovery,
immediate cold-start report delivery, delta/refresh cadence, clean `finish()`
on drain, client/peer refusal on `<root>/.kixel/node/<id>`, NTP-skew
consistency, `#56` relisted-leaf retired-CA revocation, SSE
EOF/reconnect/Content-Type/incremental-chunk bounds, `just ci`,
`nix build .#kixel --no-link`, and native Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check` after `Cargo.lock` and `rattle/kixel_policy` updates

## Waiting

- moq-dev/moq: [moq-dev/moq#15265](https://github.com/moq-dev/moq/issues/15265) adds `Grant::subscribe.exclude_hidden` (blocking any `.`-prefixed segment at any depth below non-hidden subscribe prefixes, mirroring `Publish::exclude_hidden`) and wires it into `moq-relay` so a root-level (`root: ""`) wildcard client (`subscribe: [""]`) or `Prefixes::all()` mTLS peer cannot explicitly `request()` `<uplink_root>/.kixel/node/<id>` even when `<uplink_root>` is non-empty. Check: `moq_auth::Grant::subscribe` on `moq-dev/moq` `main` supports hidden-segment exclusion below non-hidden prefixes and `moq-relay` refuses explicit `request("project/.kixel/node/edge")` from a `root: ""` wildcard subscriber with `Unauthorized`.

## Closes

- [kixel-ai/kixel#56](https://github.com/kixel-ai/kixel/issues/56) - revoking a retired CA can leave a live session up if its expired certificate was relisted

## Related

- [Adopt totals-only moq_stats::Producer and single mounted report broadcast](/quest/m2/adopt-moq-stats-producer.md) - replaces hand-rolled `control/report.rs` once upstream `moq-stats` and `Peer::with_mount_exact` land
- [Adopt moq-relay PeerConnection TLS identity and in-memory cluster TLS hooks](/quest/m2/adopt-moq-relay-cluster-tls.md) - deletes the `Dials::apply` pin-history heuristic entirely once `moq-relay` exposes peer leaf/chain fingerprints
- [Use live peer grant updates, client JWT metadata, and hidden-publish exclusions](/quest/m2/live-peer-grants-and-client-metadata.md) - adds `Grant::publish.exclude_hidden` on wildcard client JWTs and updates `control/test/reports.rs`
- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends `kixel_policy`'s remaining AnTT theorems
- [Fix wildcard LAN bridge exclusion, ambiguous renewal, and event-driven roam](/quest/m2/event-driven-lan-selection-and-renewal.md) - replaces the 5 s LAN polling loop with OS notifications and resolves `#44` and `#45`
- [Issue #44](https://github.com/kixel-ai/kixel/issues/44) - wildcard container-bridge candidate selection policy
- [Issue #45](https://github.com/kixel-ai/kixel/issues/45) - ambiguous LAN detection during renewal
