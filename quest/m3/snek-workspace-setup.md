# [S] Set up snek and rattle workspace scaffolding with a first proven mir2rs crate

## Goal

Introduce native [Rattle](https://github.com/kixel-ai/rattle) and
[`snek`](https://github.com/kixel-ai/snek) into `kixel-ai/kixel` (`snek.toml`,
`rattle/`, pinned `snek` input in `flake.nix`, `justfile` / `quest.toml` /
`.github/workflows/check.yml` proof and MIR freshness gates), and land one small
proven crate (`rattle/kixel_hash`, owning `normalize_hash` and `private(IpAddr)`
extracted from `crates/kixel/src/config.rs` and `crates/kixel/src/control/identity.rs`)
wired into `crates/kixel` via `mir2rs` so all remaining Wave 1 crates can
develop and merge in parallel.

Non-goals: rewriting full CLI, config, policy, control, or proxy state machines
here (each has its own parallel quest); switching `flake.nix`'s `packages.kixel`
or `release.yml` off Cargo yet; or editing `VISION.md` or `AGENTS.md`.

## Plan

1. **Pin `snek` and configure workspace plumbing (`flake.nix`, `snek.toml`, `justfile`, `quest.toml`, `.github/workflows/check.yml`):**
   - Add `inputs.snek.url = "github:kixel-ai/snek";` (pinned in `flake.lock`) to
     `flake.nix` and include `snek` in `devShells.*.default` without breaking
     `packages.kixel` or `nix flake check` (`nix build .#kixel --no-link` must
     still build cleanly offline without network access).
   - Add root `snek.toml` (`repository = "kixel-ai/kixel"`, `mir-url = "https://mir.moq.dev"`
     matching the org MIR bucket) and `.gitignore` entries for `.tmp/` scratch
     outputs.
   - **Keep `v0.1.0` `release.yml` and offline `nix build` working with zero
     `snek` install during Wave 1:** commit `snek rs materialize` output
     (`src/generated/` + `manifest.sha256`) for Wave 1 crates inside the Cargo
     workspace (deleted in Wave 2 by
     [retire-rust-and-publish-mir2rs-crates.md](/quest/m3/retire-rust-and-publish-mir2rs-crates.md)),
     so plain `cargo build --locked --release` in `.github/workflows/release.yml`
     (Ubuntu x86-64/ARM64 and macOS runners) and offline `nix build .#kixel`
     always succeed without `snek` on `PATH`.
   - Add `just rattle` / `just prove` / `just mir` recipes in `justfile`: every
     edit to a `rattle/` crate emitted as Rust runs `snek prove --write`,
     `snek rs materialize`, and `snek upload` (using `SNEK_R2_*` credentials),
     and CI/PR gates verify freshness with `snek prove --check`,
     `snek upload --check`, and `manifest.sha256` verification. All subsequent
     Wave 1 and Wave 2 Rattle quests follow this exact upload-and-check rule.
   - Wire diff-scoped Rattle proof, MIR-upload (`snek upload --check`), and
     materialized-Rust freshness checks into `quest.toml` (triggered on
     `rattle/`, `snek.toml`, or `flake.lock`), **and** add `rattle/` and
     `snek.toml` to `[tests.test]` and `[tests.clippy]` `paths` in `quest.toml`
     so `.rt`-only edits always re-run Rust unit, refusal, and integration
     tests. Update `.github/workflows/check.yml` to run the same MIR-upload and
     freshness checks.
2. **Land the first proven micro-crate (`rattle/kixel_hash/`) wired via `mir2rs`:**
   - Implement `#![never_panics]` `#![total]` `normalize_hash` (strict 64-hex
     SHA-256 normalization, optional case-insensitive `sha256:` prefix, strict
     colon-delimited 2-hex-digit byte groups, optional trailing colon) and
     `is_private_ipv4` / `is_private_ipv6` (RFC 1918, CGNAT `100.64.0.0/10`,
     IPv6 ULA `fc00::/7`) in `rattle/kixel_hash/src/`.
   - Prove panic freedom, termination, and output invariants in AnTT
     (`normalize_hash` always returns 64 lowercase ASCII hex bytes or an error;
     `is_private_*` rejects loopback, link-local, multicast, unspecified, and
     routable public ranges).
   - Run `snek prove --write`, `snek upload`, and `snek rs materialize` to
     commit the verified `mir2rs` Rust module for `kixel_hash`, and replace the
     hand-written `normalize_hash` (`crates/kixel/src/config.rs`) and `private`
     (`crates/kixel/src/control/identity.rs`) implementations with calls into
     the materialized `kixel_hash` module while keeping all existing unit,
     property, and integration tests green.
3. **Document proven vs. tested boundaries (`rattle/README.md`):**
   - Document clearly that Rattle proves the 64-bit MIR of `rattle/*` crates,
     while `mir2rs`, Cargo compilation, and Rust host callers remain tested,
     and document the `snek prove --write` + `snek upload` + `snek rs materialize`
     workflow.

Tests: `snek prove --check kixel_hash`, `snek upload --check`, `just ci`,
stock-runner release build verification (`cargo build --locked --release --package kixel`
without `snek` on `PATH`), `nix build .#kixel --no-link`, and native Linux
`nix flake check` (because `flake.nix` and `Cargo.lock` change).

## Hosts

- linux - proves `rattle/kixel_hash` natively and runs `nix flake check`
- nix - verifies `flake.nix` devShell and `nix build .#kixel --no-link`
