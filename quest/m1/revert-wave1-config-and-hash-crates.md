# [S] Revert Wave 1 kixel_config and kixel_hash Cargo crates until Wave 2 native Rattle

## Goal

Revert the Wave 1 `mir2rs` `rattle/kixel_config` crate (PR `#49`) back to safe
Rust `cli.rs`/`config.rs`, convert `rattle/kixel_hash` from a materialized
Cargo package into a Rattle-only library (removing `rattle/kixel_hash/Cargo.toml`,
`src/generated/`, `src/lan.rt`, and `crates/kixel`'s Cargo dependency on
`kixel_hash` and `kixel_config`), fix `just prove` / `just ci` so native Rattle
tests run when present, and fix the `materialize.sh` empty-list edge case.

This keeps `rattle/kixel_policy` and `rattle/kixel_proxy` as the only two Wave 1
`mir2rs` crates (where formal state-machine proofs pay off) while deleting
~50k LOC of mostly unproven generated `unsafe` Rust, removing duplicated
`usage-rs`/`base64`/`moq-net` parsing and the manual `[external.kixel_net]`
revision pin from `snek.toml` ahead of `v0.1.0`, and fixing three pre-existing
CLI quirks cleanly in safe Rust (`--help=foo`/`--version=foo`,
`--token-file=""` when `KIXEL_TOKEN_FILE=""`, and double `"Error: error: "`
diagnostics).

Non-goals: reverting `rattle/kixel_policy` or `rattle/kixel_proxy`; changing
the `kixel` CLI or TOML schema; or deleting `snek` / `rattle/` workspace
scaffolding.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Keep `kixel_policy` and `kixel_proxy` in Wave 1, defer `kixel_control`
  (drop draft PR `#50`), and revert `kixel_config` and the `kixel_hash` Cargo
  package until Wave 2 native Rattle.** ✅ Eliminates ~50k LOC of mostly
  unproven generated `unsafe` Rust and throwaway `usage-rs`/`base64`/`moq-net`
  duplication before `v0.1.0` while preserving proven admission and proxy state
  machines (rejected: keeping all 4 Wave 1 crates; keeping PR `#50`; reverting
  all of Wave 1).

Implementation guidance:

1. **Revert `rattle/kixel_config` and restore safe Rust `cli.rs` / `config.rs`:**
   - Remove `rattle/kixel_config/` and drop it from root `Cargo.toml`,
     `crates/kixel/Cargo.toml`, and `Cargo.lock`.
   - Restore safe Rust `crates/kixel/src/cli.rs` and
     `crates/kixel/src/config.rs` (from before PR `#49`, preserving useful
     non-parity end-to-end test cases from `crates/kixel/tests/config.rs`), and
     independently fix three pre-existing CLI quirks in safe Rust: stop
     prefixing `anyhow` messages with a duplicate `error:` (eliminating
     `"Error: error: "`), keep an explicit empty `--token-file=""` failing loud
     even when `KIXEL_TOKEN_FILE=""`, and reject attached values on
     `--help=...` / `--version=...`.
   - Delete `crates/kixel/src/cli/parity.rs` and `crates/kixel/src/config/parity.rs`
     (which also fixes the `flake.nix` `rustSource` / `include_str!("../../../../snek.toml")`
     mismatch).
   - Remove `[external.kixel_net]` from `snek.toml` and its manual rev reminder
     from `justfile`'s `moq-bump` recipe (no remaining Wave 1 Rattle crate
     depends on `kixel_net`).
2. **Make `rattle/kixel_hash` a Rattle-only library (zero generated Rust):**
   - Remove `[rs]` from `rattle/kixel_hash/snek.toml`, delete
     `rattle/kixel_hash/Cargo.toml`, `src/lib.rs`, `src/main.rt`, `src/lan.rt`,
     and `src/generated/`, and drop `kixel_hash` from root `Cargo.toml` and
     `crates/kixel/Cargo.toml`.
   - Restore the 10-line safe Rust RFC 1918 / `100.64.0.0/10` / `fc00::/7`
     check in `crates/kixel/src/control/identity.rs` (already exhaustively
     verified across all 65,536 prefixes in `control/test/roam.rs`).
   - Keep `rattle/kixel_hash/src/fingerprint.rt` as the shared Rattle-only
     library consumed by `rattle/kixel_policy` (and update `rattle/README.md`
     so `kixel_policy` / `kixel_proxy` are the documented `[rs]` export
     examples).
3. **Tighten Rattle build plumbing (`scripts/materialize.sh`, `justfile`):**
   - Guard empty `snek list` output in `scripts/materialize.sh` (`[ -n "$crate" ] || continue`).
   - Run `snek prove --tests` (when any Rattle crate defines tests) or document
     and wire `snek prove --check` cleanly in `justfile` so Rattle unit tests
     cannot go unexecuted in CI.
   - Re-run `just mir` (if `kixel_hash` / `kixel_policy` ledgers change),
     `just rattle`, `just ci`, `nix build .#kixel --no-link`, and native Linux
     `nix flake check`.
   - Close draft [PR #50](https://github.com/kixel-ai/kixel/pull/50) with a
     comment noting `kixel_control` is deferred to Wave 2 native Rattle.

Tests: `just rattle`, `just ci`, `nix build .#kixel --no-link`, and native
Linux `nix flake check`.

## Hosts

- linux - runs `just rattle`, `just ci`, and `nix flake check`
- nix - verifies `flake.nix` and `Cargo.lock` after removing the two crates

## Related

- [kixel-ai/snek#994](https://github.com/kixel-ai/snek/issues/994) - upstream issue to share `rt.rs` and `simd.rs` across workspace crates
- [kixel-ai/snek#995](https://github.com/kixel-ai/snek/issues/995) - upstream issue to make `rt::must` / `rt::unreachable` panic/trap by default while `mir2rs` is unverified
