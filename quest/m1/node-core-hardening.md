# [M] Modularize kixel node, switch CLI to usage-rs, and fix peer lease/config gaps

## Goal

Split the monolithic `crates/kixel/src/main.rs` into focused modules (`cli`,
`config`, `policy`, plus `proxy` if present), replace the hand-rolled argv
parser with `usage-rs`, support inbound-only mTLS peers via optional
`[[peer]].url`, fix the `Policy.active` reconnect-revocation bug, and add full
TOML config loading and reconnect test coverage.

Non-goals: dynamic `kixel.ai` control-plane sync or outbound leaf pinning
(owned by [control-client.md](/quest/m1/control-client.md)); adding new proxy
protocols (owned by [udp-proxy.md](/quest/m1/udp-proxy.md)); or exposing
`moq-relay`'s full internal flag surface verbatim.

## Plan

Decided 2026-12-30 with the maintainer (`/quest-plan`, 24h audit follow-up):

- **Split `crates/kixel/src/` into modules, switch CLI parsing to `usage-rs`,
  make `[[peer]].url` optional, and fix `Policy.active`.** ✅ Dogfoods
  `usage-rs` (already in `Cargo.lock` via `moq-relay`, adding zero new crate
  dependencies), fixes a real reconnect-revocation bug and missing inbound-only
  peer support, and establishes clean module boundaries before `udp-proxy` and
  `control-client` land (rejected: adding `clap` as a second CLI framework;
  minimal bugfix only while keeping the hand-rolled parser and monolithic
  `main.rs`; leaving `main.rs` as-is).

Implementation guidance:

1. **Fix `Policy.active` peer lease tracking (`policy` module):**
   - Replace `HashMap<String, moq_auth::lease::Producer>`—where inserting a
     second lease for the same `peer.id` drops the previous `Producer` and
     immediately revokes the active session with `Reason::Dropped`—with
     per-session lease tracking keyed by a unique connection handle (recording
     peer `id` and verified `tls.chain` hashes, and pruning ended leases).
   - Ensure overlapping reconnects and zero-downtime certificate renewals never
     revoke an existing live peer session, while preserving the handles
     [control-client.md](/quest/m1/control-client.md) needs to renew deadlines
     or revoke all sessions matching a peer ID or chain hash.
2. **Inbound-only peers, fail-loud TOML config, and cleanup (`config` module):**
   - Make `[[peer]].url` optional (`Option<String>`): when omitted, register
     the entry for inbound mTLS `PeerAdmission` only (requiring at least one
     `cert_hashes` entry so an inbound-only entry cannot be dead) without
     pushing an outbound dial to `relay.cluster.connect`; when present,
     validate `ensure_secure_url` and dial outbound as before.
   - Deduplicate `normalize_hash` work in `resolve()`.
   - Fail loud when a TOML config sets `[listen.tls] root` (or `[web]` /
     `[web.https] root`, ensuring public HTTPS/WebSocket listeners cannot
     re-enable client-CA mTLS if `web` is ever enabled) instead of silently
     clearing it, keeping public listeners strictly JWT-only.
   - Update `integration.rs`'s `node_cli` helper to use distinct public
     listener and mesh peer certificates instead of reusing the mesh identity
     on `[listen]`, and configure inbound-only peers via `--config` / CLI
     rather than mutating `config.policy.peers` directly in tests.
   - Remove any unused direct dependencies from `crates/kixel/Cargo.toml` (for
     example `kixel-net` if still unreferenced).
3. **Replace hand-rolled CLI with `usage-rs` (`cli` module):**
   - Define `kixel`'s compact CLI surface (preserving any subcommands and flags
     already landed by [tcp-proxy.md](/quest/m1/tcp-proxy.md) or
     [anycast-push.md](/quest/m2/anycast-push.md)) with `usage-rs = "7"`
     (already locked in `Cargo.lock`).
   - Fix `--kixel false` alongside `--kixel=false`, remove the
     `Err(answer) if answer.starts_with("kixel ")` exit hack, and preserve
     strict rejection of raw `--token` flags.
4. **Tests:**
   - Live/socket test proving a second overlapping inbound mTLS connection from
     the same peer `id` does **not** drop or revoke the first live session.
   - Integration test configuring an inbound-only peer purely through TOML
     `--config` (without mutating `config.policy` in Rust).
   - Unit/integration tests for `load_file`: valid TOML covering all
     `FileSettings` keys, `[kixel]` bool vs table, rejection of `[auth]`,
     `cluster.{connect,token,api,lan}`, `[listen.tls] root`, and
     `[web.https] root`, plus CLI tests for `--kixel false`, `--kixel=false`,
     and raw `--token` rejection.
   - `just check`.

## Related

- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - builds live renewal and revocation on top of per-session peer lease tracking
- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - shares `crates/kixel/src/` CLI and config surface
- [Explicit 1:1 UDP datagram proxying over kixel-net datagrams](/quest/m1/udp-proxy.md) - extends the modularized CLI and proxy layer
