# [M] Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration

## Goal

Fix the verified control-plane, stats-reporting, and documentation bugs audited
in PRs `#33` and `#42` before `v0.1.0`:

1. **Non-fatal, isolated node reports (`control/report.rs`, `control.rs`,
   `rattle/kixel_policy`):** telemetry failures never terminate `serve()` or
   drop data-plane traffic, and `<root>/.kixel/node/<id>` reports are isolated
   from public JWT client and mTLS peer subscriptions (only upstream/control
   links can subscribe to node reports, while authorized uplink JWTs keep
   publishing `.kixel/node/<id>`).
2. **Control-plane correctness (`control/snapshot.rs`, `control.rs`,
   `control/api.rs`, `control/lan.rs`):** eliminate wall-clock skew between
   `Snapshot::plan` and `Dials::apply`, validate control upstream token root
   overlap, notify `roots` only after `snapshot.json`/`ca.pem` are durable on
   disk, classify oversize CSR responses cleanly, fix RFC 9110 `Content-Type`
   parsing, incrementally bound SSE chunk consumption, add suspend-safe renewal
   expiry checks, offline startup `/csr` backoff, an explicit LAN poll interval,
   and percent-decoded `node` ID handling.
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
  unrepresentable for clients and peers rather than relying on `RouteOptions::hidden()`
  and `node_id` obscurity (rejected: leaving reports subscribable on
  `cluster.origin`).

Implementation guidance:

1. **Non-fatal telemetry (`crates/kixel/src/control/report.rs`, `control.rs`):**
   - Handle `Reporter::replace` and `Reporter::publish` errors by logging and
     backing off inside the reporter task instead of `?`-propagating out of
     `serve()`'s `tokio::select!` or `updates` loop.
   - Validate non-empty single-segment `id` in `report::path` (rejecting empty
     `id` and multi-segment `a/b`) and compute `totals(&self.registry)` /
     Deflate outside the `reports` mutex where practical.
2. **Isolate `.kixel/` node reports (`rattle/kixel_policy`, `policy.rs`,
   `control/report.rs`, `control/snapshot.rs`):**
   - In `rattle/kixel_policy`, reserve the `.kixel` namespace from client JWT
     and mTLS peer **subscribe** grants with an AnTT theorem so explicit
     `.kixel` / `.kixel/...` subscribe prefixes or roots are refused/stripped,
     without blocking authorized uplink JWT `publish` grants targeting
     `.kixel/node/<id>` (used by edge-to-hub deployments and
     `control/test/reports.rs:296-305`).
   - Inspect pinned `moq-relay` / `moq-net` (`origin::Consumer::with_hidden(false)`
     and `Peer::with_mount`): publish the node report at a reserved internal
     path exposed to upstream dials via `Peer::with_mount`, and verify whether
     a public JWT client with wildcard `subscribe: [""]` or an mTLS peer with
     `subscribe: Prefixes::all()` can still explicitly `request()` the report.
     If `moq-relay` lacks a subscriber-side prefix exclusion for wildcard `""`
     grants, file/land the minimal upstream `moq-dev/moq` exclusion hook first
     (or gate on it) rather than leaving wildcard clients/peers able to read
     the report.
   - Add real-node integration refusal tests where both a wildcard public JWT
     client and an mTLS peer explicitly request `<root>/.kixel/node/<id>` and
     are refused, while the upstream still receives live totals (updating the
     peer visibility assertions in `control/test/reports.rs:209,262` and
     verifying each refusal fails if the guard is removed).
3. **Fix `Snapshot::plan` and `Dials::apply` (`control/snapshot.rs`):**
   - Capture `now: Wall` once in `Snapshot::plan` and carry it in `Plan` for
     `Dials::apply` so NTP backward steps between `plan` and `apply` cannot
     turn a naturally expired leaf into a false withdrawal kill. Keep existing
     natural-expiry pin retention limited to live sessions whose peer still has
     a valid replacement certificate/deadline (never calling `cluster.connect`
     with an empty fingerprint list).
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
client/peer refusal on `<root>/.kixel/node/<id>`, NTP-skew consistency, SSE
EOF/reconnect/Content-Type/incremental-chunk bounds, and `just ci` +
`nix flake check`.

## Related

- [Close remaining kixel_policy and kixel_hash AnTT proof gaps](/quest/m3/harden-kixel-policy-proofs.md) - extends `kixel_policy`'s remaining AnTT theorems
- [Fix wildcard LAN bridge exclusion, ambiguous renewal, and event-driven roam](/quest/m2/event-driven-lan-selection-and-renewal.md) - replaces the 5 s LAN polling loop with OS notifications and resolves `#44` and `#45`
- [Issue #44](https://github.com/kixel-ai/kixel/issues/44) - wildcard container-bridge candidate selection policy
- [Issue #45](https://github.com/kixel-ai/kixel/issues/45) - ambiguous LAN detection during renewal
