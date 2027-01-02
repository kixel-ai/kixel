# [M] Fix control-plane reliability bugs, align pull telemetry, and drop pre-v0.1.0 identity migration

## Goal

Fix the verified control-plane, stats-reporting, and documentation bugs audited
in PRs `#33` and `#42` (plus the immediate MoQ telemetry fixes and `#56`)
before `v0.1.0`:

1. **Non-fatal, MoQ-aligned node reports & local `.kixel` reservation
   (`control/report.rs`, `control.rs`, `rattle/kixel_policy`):** telemetry
   failures never terminate `serve()` or drop data-plane traffic;
   `<root>/.kixel/node/<id>` reports use `with_max_age(None)`, deltas with
   `Refresh::with_ratio(8)` + `poll_refresh()`, demand-driven initial publish,
   and clean `finish()` via `Relay::accepted_left()` on drain; and
   `rattle/kixel_policy` reserves any `.kixel` path segment in explicit client
   JWT and mTLS peer **subscribe** roots/prefixes (proven in AnTT, without
   blocking uplink JWT `publish` grants targeting `.kixel/node/<id>`).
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

Non-goals: blocking wildcard `subscribe: [""]` JWT clients and `Prefixes::all()`
mTLS peers (both accepted and dialed) from reading `<root>/.kixel/node/<id>`
via upstream `exclude_hidden` (split into
[isolate-kixel-node-reports.md](/quest/m1/isolate-kixel-node-reports.md) so
this quest builds now without waiting on `moq-dev/moq#15265`); porting
`control/` to Rattle (deferred to Wave 2 native Rattle); resolving the LAN
candidate-selection policy questions already tracked in
[issue #44](https://github.com/kixel-ai/kixel/issues/44) and
[issue #45](https://github.com/kixel-ai/kixel/issues/45).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Gate `v0.1.0` on fixing the verified control-plane/telemetry bugs and
  dropping pre-`v0.1.0` legacy `identity.json` migration.** ✅ Prevents
  shipping data-plane crashes on stats errors, false peer drops on expiry/NTP
  skew, torn CA/snapshot disk writes, and dead pre-v0.1.0 migration code
  (rejected: deferring to `m2`; leaving `identity.json` migration in `v0.1.0`).

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit and
[PR #58 comment](https://github.com/kixel-ai/kixel/pull/58#issuecomment-8300293649)):

- **Keep pull telemetry (`<root>/.kixel/node/<id>`), fold the immediate
  `moq-net`/`moq-json` report fixes into this `m1` quest, and defer
  `moq_stats::Producer` + single-mounted broadcast cleanup to `m2`.** ✅ Ships
  accurate, low-overhead, non-aborting pull telemetry in `v0.1.0` without
  changing the control-panel contract or blocking `v0.1.0` on upstream
  `moq-stats` refactoring (rejected: switching node telemetry to `N:1`
  `PUSH`/`LISTEN`; deferring all report fixes to `m2`).
- **Split `.kixel` subscribe isolation for wildcard JWT clients and mTLS peers
  out into [isolate-kixel-node-reports.md](/quest/m1/isolate-kixel-node-reports.md)
  (still `Required` by `release-v0-1-0.md`, waiting on `moq-dev/moq#15265`), and
  build everything in this quest that does not need `moq#15265` (including
  `#56`) now.** ✅ Unblocks all non-upstream `v0.1.0` control and telemetry
  fixes immediately without shipping `v0.1.0` without isolation (rejected:
  shipping `v0.1.0` without isolation; holding the whole quest on `moq#15265`).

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
     `moq-stats/src/produce.rs:709-710` so `track::Info::default()`'s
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
2. **Reserve explicit `.kixel` subscribe paths locally (`rattle/kixel_policy`,
   `policy.rs`):**
   - In `rattle/kixel_policy`, reject or strip any client JWT or mTLS peer
     **subscribe** root or prefix containing a `.kixel` path segment at **any**
     position (so explicit `.kixel/...` and `<root>/.kixel/...` subscribe
     grants are refused right now without waiting on `moq-dev/moq#15265`),
     without blocking authorized uplink JWT `publish` grants targeting
     `.kixel/node/<id>` (used by edge-to-hub deployments and
     `control/test/reports.rs:296-305`).
   - Prove the reservation in `rattle/kixel_policy/specs/Lib.antt`, regenerate
     via `just mir`, verify via `just rattle`, and add real-node refusal tests
     for explicit `.kixel` and `project/.kixel/node/<id>` subscribe grants
     (verifying each refusal fails if the guard is removed).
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
on drain, explicit `.kixel` subscribe refusal (failing if the guard is
removed), NTP-skew consistency, `#56` relisted-leaf retired-CA revocation, SSE
EOF/reconnect/Content-Type/incremental-chunk bounds, `just mir`, `just rattle`,
`just ci`, `nix build .#kixel --no-link`, and native Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check` after regenerating `rattle/kixel_policy/src/generated/`

## Closes

- [kixel-ai/kixel#56](https://github.com/kixel-ai/kixel/issues/56) - revoking a retired CA can leave a live session up if its expired certificate was relisted

## Related

- [Isolate .kixel node reports from client and peer subscriptions](/quest/m1/isolate-kixel-node-reports.md) - gates `v0.1.0` on `.kixel` subscribe isolation once `moq-dev/moq#15265` lands
- [Adopt totals-only moq_stats::Producer and single mounted report broadcast](/quest/m2/adopt-moq-stats-producer.md) - replaces hand-rolled `control/report.rs` once upstream `moq-stats` and `Peer::with_mount_exact` land
- [Adopt moq-relay PeerConnection TLS identity and in-memory cluster TLS hooks](/quest/m2/adopt-moq-relay-cluster-tls.md) - deletes the `Dials::apply` pin-history heuristic entirely once `moq-relay` exposes peer leaf/chain fingerprints
- [Fix wildcard LAN bridge exclusion, ambiguous renewal, and event-driven roam](/quest/m2/event-driven-lan-selection-and-renewal.md) - replaces the 5 s LAN polling loop with OS notifications and resolves `#44` and `#45`
- [Issue #44](https://github.com/kixel-ai/kixel/issues/44) - wildcard container-bridge candidate selection policy
- [Issue #45](https://github.com/kixel-ai/kixel/issues/45) - ambiguous LAN detection during renewal
