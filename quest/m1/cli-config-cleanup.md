# [S] Trim asymmetric push CLI flags and enforce KIXEL_* env validation

## Goal

Remove the 6 asymmetric `--kixel-{client,peer}-push*` CLI flags added in PR #12
so all `[kixel.client]` / `[kixel.peer]` limits live uniformly in TOML, wire
`KIXEL_*` environment variables and unknown-env rejection into `usage-rs` so
`kixel --help` documents them and typos fail loud, fail loud on conflicting
TOML TLS/cluster overrides, and delete the speculative unused
`Policy::renew_matching` / `Policy::revoke_matching` helpers (already demoted
to `#[cfg(test)]` by PR #29).

Non-goals: removing `[kixel.client]` / `[kixel.peer]` TOML push limit tables
from `moq-relay` config; changing `--kixel`, `--expose`, `--dial`, or
`--allow-non-loopback` flag syntax; or altering control-panel snapshot
semantics.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, audit follow-up):

- **Drop the 6 `--kixel-{client,peer}-push*` CLI flags (TOML-only, matching
  `tunnels`/`flows`/`buffer`) and wire `KIXEL_*` env validation through
  `usage-rs`.** ✅ Keeps the pre-`v0.1.0` CLI small and symmetric with
  [VISION.md](/VISION.md), documents `KIXEL_*` env vars in `--help`, and turns
  silent `KIXEL_*` env typos into hard errors (rejected: keeping the 6 push
  limit CLI flags; leaving CLI and env handling as-is).

Implementation guidance:

1. **Remove the 6 asymmetric push-limit CLI flags (`crates/kixel/src/cli.rs`,
   `crates/kixel/src/config.rs`):**
   - Delete `--kixel-client-pushes`, `--kixel-client-push-groups`,
     `--kixel-client-push-buffer`, `--kixel-peer-pushes`,
     `--kixel-peer-push-groups`, and `--kixel-peer-push-buffer` from `UsageCli`,
     `Cli`, and `Cli::resolve`.
   - Keep `[kixel.client]` and `[kixel.peer]` TOML support intact (including
     `limit_routing` auto-enabling `kixel` and rejecting `kixel = false` when
     any `[kixel.client]` / `[kixel.peer]` limit is configured in TOML).
   - Update tests in `crates/kixel/src/config/test.rs` to verify TOML push
     limits continue to work and that the removed flags are rejected as unknown.
2. **Wire `KIXEL_*` env vars and unknown-env rejection (`crates/kixel/src/cli.rs`):**
   - Enforce unknown `KIXEL_*` environment variable rejection (via
     `#[usage(unknown_env(prefix = "KIXEL_"))]` on `UsageCli` if `usage-rs`
     supports declaring env-only `KIXEL_CONTROL_TOKEN` without exposing a raw
     `--control-token` CLI flag, or via an explicit `KIXEL_*` allowlist check
     for `KIXEL_TOKEN_FILE` and `KIXEL_CONTROL_TOKEN` alongside `usage-rs`
     env binding on `--token-file`). Ensure `kixel --help` documents both
     `KIXEL_TOKEN_FILE` and `KIXEL_CONTROL_TOKEN` and misspelled `KIXEL_*`
     variables fail loud at parse time.
   - Preserve empty-env behavior (an empty `KIXEL_TOKEN_FILE` leaves config
     file settings in effect) and secret non-echoing (never leak inline
     `--token=...`, `--control-token=...`, or `KIXEL_CONTROL_TOKEN` values in
     diagnostics).
3. **Fail loud on conflicting TOML TLS/cluster settings
   (`crates/kixel/src/config.rs`):**
   - Reject TOML configs that set both top-level `peer_cert`/`peer_key`/`mesh_ca`
     and `[connect.tls]` or `[cluster.listen]` `cert`/`key`/`root` instead of
     silently overwriting the relay table.
   - Consolidate `load_file`'s top-level wrapper key list so adding or removing
     a `FileSettings` field cannot drift from the key-stripping list.
4. **Delete speculative dead `Policy` helpers (`crates/kixel/src/policy.rs`):**
   - Remove `Policy::renew_matching` and `Policy::revoke_matching` (unused in
     production and demoted to `#[cfg(test)]` when PR #29 replaced them with
     `Policy::replace`), updating `crates/kixel/src/policy/test.rs` to assert
     the same renewal, pruning, and revocation invariants through the live
     `Policy` API.

Tests: unit and `proptest` coverage in `cli::test`, `config::test`, and
`policy::test` (including refusal tests for removed flags, unknown `KIXEL_*`
env vars, secret non-echoing, and TOML TLS conflicts, verified to fail if their
guards are removed), plus `just ci`.
