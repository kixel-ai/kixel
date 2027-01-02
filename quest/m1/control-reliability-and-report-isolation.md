# [M] Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration

## Goal

Fix the verified control-plane, stats-reporting, and documentation bugs audited
in PRs `#33` and `#42` before `v0.1.0`:

1. **Non-fatal, isolated node reports (`control/report.rs`, `control.rs`,
   `rattle/kixel_policy`):** telemetry failures never terminate `serve()` or
   drop data-plane traffic, and `<root>/.kixel/node/<id>` reports are isolated
   from public JWT clients and mTLS peers (only upstream/control links can
   subscribe to node reports).
2. **Control-plane correctness (`control/snapshot.rs`, `control.rs`,
   `control/api.rs`, `control/lan.rs`):** preserve live peer sessions across
   natural leaf expiry before renewal arrives, eliminate wall-clock skew
   between `Snapshot::plan` and `Dials::apply`, validate control upstream token
   root overlap, notify `roots` only after `snapshot.json`/`ca.pem` are durable
   on disk, fix `Feed::read()` error-type shadowing, RFC 9110 `Content-Type`
   parsing, pre-extend SSE chunk bounds, suspend-safe renewal expiry checks,
   offline startup `/csr` backoff, explicit LAN poll interval, `kixel`-flip
   empty-peer check, and percent-decoded `node` ID handling.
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
     and mTLS peer `subscribe` (and `publish`) grants with an AnTT theorem so
     explicit `.kixel` / `.kixel/...` prefixes or roots are refused/stripped.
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
     are refused, while the upstream still receives live totals (and verify
     each refusal fails if the guard is removed).
3. **Fix `Snapshot::plan` and `Dials::apply` (`control/snapshot.rs`):**
   - Capture `now: Wall` once in `Snapshot::plan` and carry it in `Plan` for
     `Dials::apply` so NTP backward steps between `plan` and `apply` cannot
     turn a naturally expired leaf into a false withdrawal kill.
   - When every certificate for a peer in `Snapshot::plan` is naturally expired
     (`expires <= now`, none revoked), do not `continue`-drop the peer before
     `Dials::apply` and `Policy::replace`; carry an empty `allowed` dial/peer
     retention entry so existing live connections authenticated by the
     naturally expired leaf remain alive while new dials/admissions are refused.
   - Validate each upstream's `token_root` against its uplink URL path
     (matching static config's `upstream_root` check).
4. **Fix control loop, SSE stream, and LAN poller (`control.rs`,
   `control/api.rs`, `control/lan.rs`):**
   - Move `roots.send_replace(incoming.mesh_ca.clone())` in `control.rs` to run
     *after* `snapshot.json` and `ca.pem` are durably written to disk (and
     after `dials.apply` succeeds) so renewal cannot publish a new-CA `leaf.pem`
     ahead of the matching `snapshot.json`.
   - In `Feed::read()` (`api.rs`), preserve `std::io::Error` and mid-stream
     `reqwest::Error` instead of wrapping `stream.next().await` in
     `InvalidSnapshot`, so `"control stream closed"` and transport timeouts log
     accurately; classify oversize CSR responses cleanly instead of falling
     through to `"certificate verification failed"`.
   - Parse SSE `Content-Type` per RFC 9110 (`.trim().eq_ignore_ascii_case("text/event-stream")`)
     and check `self.buffer.len() + chunk.len() <= MAX_DOCUMENT` *before*
     `self.buffer.extend_from_slice(&chunk)` (matching `enroll()`).
   - Check wall-clock certificate renewal deadline on wake/poll ticks in
     `renew()` so OS suspend/hibernate cannot delay renewal past expiry; use
     initial backoff on offline startup renewal instead of `Duration::ZERO`;
     replace `moq_net::reconnect::Backoff::default().max.unwrap()` in `lan.rs`
     with an explicit `Duration::from_secs(5)` constant; check
     `peers.snapshot().peers.is_empty()` before awaiting `peers.changed()` on a
     `kixel` flip; and percent-decode the `node` path segment consistently in
     `Api::new`.
5. **Drop pre-`v0.1.0` `identity.json` migration and fix `README.md`:**
   - Delete legacy `identity.json` reading/renaming in `control/identity.rs`
     (keeping only PEM-addressed `identity-<sha256>.json`) and remove the
     legacy rollback paragraph from `README.md`.
   - Fix `README.md` to clarify that `--cluster-listen '[::]:4443'` in control
     mode enrolls an IPv6 ULA SAN (so IPv4 peers cannot satisfy mTLS SAN
     verification), note that full-tunnel VPN routes win route selection, and
     clean up the misplaced static `--peer` sentence.

Tests: real multi-node control tests covering non-fatal report error recovery,
client/peer refusal on `<root>/.kixel/node/<id>`, expired-only peer session
retention, NTP-skew consistency, SSE EOF/Content-Type/oversize bounds, and
`just ci` + `nix flake check`.

## Related

- [Strengthen kixel_policy proofs and revoke tunnel scopes when kixel is disabled](/quest/m3/harden-kixel-policy-proofs.md) - extends `kixel_policy`'s remaining AnTT theorems
- [Issue #44](https://github.com/kixel-ai/kixel/issues/44) - wildcard container-bridge candidate selection policy
- [Issue #45](https://github.com/kixel-ai/kixel/issues/45) - ambiguous LAN detection during renewal
