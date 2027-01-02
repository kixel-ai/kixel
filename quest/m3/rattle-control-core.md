# [M] Rewrite control-plane state machines into proven Rattle crate kixel_control

## Goal

Rewrite all pure control-plane parsing, validation, compilation, and lifecycle
state machines across `crates/kixel/src/control.rs`, `control/api.rs`,
`control/identity.rs`, `control/snapshot.rs`, `control/report.rs`, and
`control/lan.rs` (added by [PR #42](https://github.com/kixel-ai/kixel/pull/42))
into proven single-owner sans-IO `#![never_panics]` `#![total]` Rattle crate(s)
(`rattle/kixel_control`), wire `crates/kixel/src/control/` onto their `mir2rs`
output, and delete the replaced hand-written Rust logic while preserving full
parity across `crates/kixel/src/control/test.rs` and `control/test/*.rs`.

Non-goals: replacing `reqwest`, `rcgen`, `x509-parser`, `rustls`, `tempfile`,
or `std::fs` I/O yet (those move in
[native-control-transport-and-rind-tls.md](/quest/m3/native-control-transport-and-rind-tls.md)).

## Plan

1. **Design modular sans-IO control crates/modules (`rattle/kixel_control/src/`):**
   - `url.rt` & `sse.rt` (from `control/api.rs`): strict control URL validation
     (`https` or loopback `http`, no userinfo/query/fragment, exact trailing
     `/v1/projects/<p>/sites/<s>/nodes/<n>` path), bounded streaming SSE
     line/event framer (`MAX_DOCUMENT = 2 MiB` hard cap on both raw lines and
     accumulated `data:` buffers), `Phase::{Startup, Running}` HTTP status
     retry policy (`401`/`403` never retried; startup fails fast on non-408/429
     `4xx`), credential-safe error-cause classification, and exponential
     backoff calculation.
   - `snapshot.rt` & `dials.rt` (from `control/snapshot.rs`): complete
     `Snapshot::plan` validator/compiler (node ID match, private-IP peer check
     via `kixel_hash`, normalized non-expired non-revoked cert deadlines,
     reserved LAN path refusal, duplicate URL/ID/cert-hash refusal, `kixel`
     scope gating) and `Dials` registration/session-pin diff engine (retaining
     naturally-expired leaf pins for observed live connections across cert
     rotation while immediately dropping withdrawn unexpired leaves and revoked
     leaves/issuers).
   - `lan.rt` (from `control/lan.rs` / PR #42 and
     [event-driven-lan-selection-and-renewal.md](/quest/m2/event-driven-lan-selection-and-renewal.md)):
     address-family + private-IP candidate filtering, default-route selection
     (including bridged default-route LANs), local-bridge exclusion on
     no-route/public-route fallback, refusal of port `0`, loopback, link-local,
     public, or ambiguous multi-IP inputs at startup, and sticky-interface
     `(ip, interface)` renewal when later ambiguity leaves the enrolled address
     assigned on the same interface.
   - `lifecycle.rt` (from `control.rs` & `control/identity.rs`): pure state
     machine for enrollment, CA-mismatch `rejoin`, half-life + CA-change +
     LAN-IP-roam renewal scheduling, offline cached startup verification
     decision, and `snapshot.kixel` flip generation-drain transitions (draining
     rules, dial withdrawal wait, `trigger.start()`, next-generation handoff).
   - `report.rt` (from `control/report.rs`): `/.kixel/node/<id>` report path
     validation (rejecting `*`, control chars, `.`, `..`), steady-clock
     millisecond timestamp computation, and tier-only `TotalsFrame` aggregation
     (never carrying path or session labels).
2. **Prove key security and boundedness theorems in AnTT (`rattle/kixel_control/specs/`, `proofs/`):**
   - **Bounded SSE framing:** `sse::Event` never buffers more than
     `MAX_DOCUMENT` bytes regardless of adversarial input chunking or missing
     newlines, and always terminates.
   - **Pin revocation & withdrawal soundness:** `Dials::apply` never retains a
     revoked leaf or a leaf whose issuer set intersects `revoked`, and never
     retains an unlisted unexpired leaf.
   - **Private-IP & credential isolation:** `Snapshot::plan` rejects every
     non-private local peer IP; `Phase::retry_status` never retries HTTP 401 or
     403 in either `Startup` or `Running`; `lan` startup selection never
     selects loopback, link-local, public, fallback-only local bridge, or
     ambiguous addresses (and sticky renewal selects an ambiguous candidate
     only when it matches the currently enrolled `(ip, interface)`).
   - **Zero-cardinality reporting:** `report` aggregates strictly by tier key.
3. **Wire `crates/kixel/src/control/` onto `mir2rs` and verify:**
   - Replace hand-written logic in `control.rs`, `control/api.rs`,
     `control/snapshot.rs`, `control/report.rs`, and `control/lan.rs` with thin
     async/HTTP/FS/TLS adapters calling `kixel_control` via `mir2rs`.
   - Keep all `control/test.rs`, `control/test/reports.rs`, and
     `control/test/roam.rs` tests passing, run
     `snek prove --write` + `snek upload` + `snek rs materialize`, and verify
     refusal/revocation/roam mutation tests still fail if their Rattle guards
     are removed.

Tests: `snek prove --check kixel_control`, `snek upload --check`, and `just ci`.

## Related

- [PR #42](https://github.com/kixel-ai/kixel/pull/42) - added `control/lan.rs` and PEM-addressed identity persistence, which `lan.rt` must match
- [moq-dev/moq#14982](https://github.com/moq-dev/moq/issues/14982) - `moq_json` Rattle graduation in `moq-dev/moq`
