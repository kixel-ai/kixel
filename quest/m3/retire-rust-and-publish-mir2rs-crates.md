# [S] Retire hand-written Rust crates and publish kixel-00 via snek release

## Goal

Delete all remaining hand-written Rust application and test code in
`crates/kixel` and `crates/kixel-test-client` (plus Wave 1's temporary
committed `src/generated/` materialized files and Rust-only workspace
scaffolding no longer needed once native Rattle owns the `kixel` and
`kixel-test-client` binaries), configure pure-Rattle `snek rs materialize` +
`snek rs verify-package` + `snek release` publishing for `kixel-00` on
`crates.io`, and verify zero hand-written Rust node/CLI/test code remains while
`just ci`, `nix build .#kixel --no-link`, native Linux `nix flake check`, and
`snek rs verify-package` all pass cleanly.

Non-goals: keeping a Cargo binary crate for `cargo install kixel` (decided
2027-01-01: ship the `kixel` executable natively via GitHub Releases,
`kixel.ai/install`, OCI, and Nix); publishing a speculative `kixel-core` crate
for internal node CLI/policy/control modules with no named external Rust
consumer (decided 2027-01-01 in `/quest-review`); or deleting the narrow
`kixel_tls_rind` `staticlib` driver if pure-Rattle TLS 1.3 + X.509 over `rind`
crypto primitives has not yet landed (track its retirement in a follow-up
GitHub issue with an explicit deletion trigger).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan` and `/quest-review`):

- **Publish only `kixel-00` to `crates.io` via `snek release` (add `kixel-core`
  later only if a named Rust consumer asks for it), and delete `crates/kixel`
  and `crates/kixel-test-client`.** ✅ Leaves `kixel-ai/kixel` completely off
  hand-written Rust while external Rust wire consumers get semver `crates.io`
  `kixel-00` releases backed by proven Rattle MIR, without committing internal
  node flags/policy to permanent `crates.io` semver (rejected: retaining a thin
  Rust Cargo binary crate for `cargo install kixel`; publishing an unconsumed
  `kixel-core` library crate).

Implementation guidance:

1. **Configure pure-Rattle `mir2rs` publishing for `kixel-00` (`snek.toml`, `rattle/kixel_00/`):**
   - Configure `kixel-00` (with cross-crate `mir2rs` linking against published
     `moq-*` `mir2rs` crates, and `library.toml` if `kixel-00` spans multiple
     `.rt` crates) for pure-Rattle `snek rs verify-package` and
     `snek release {plan, bump, publish}` with zero checked-in generated `.rs`
     files in git.
   - Verify `snek rs verify-package` builds and tests the materialized
     `kixel-00` crate offline without `snek` and stays well below
     `crates.io`'s 10 MiB tarball limit.
2. **Delete hand-written Rust crates, temporary Wave 1 materialized files, and Rust-only scaffolding:**
   - Delete `crates/kixel/` (including Wave 1's committed `src/generated/`
     materialized modules) and `crates/kixel-test-client/`, root `Cargo.toml`
     / `Cargo.lock` / `clippy.toml` / `rust-toolchain.toml` (keeping any
     temporary `kixel_tls_rind` `staticlib` driver manifest isolated in its own
     subdirectory).
   - Update `justfile`, `quest.toml`, `.github/workflows/check.yml`,
     `CONTRIBUTING.md`, and `README.md` so CI runs Rattle formatting, proofs,
     `snek upload --check`, native integration tests, `snek rs verify-package`,
     release-signing smoke tests, and `quest check` (without modifying
     `VISION.md` or `AGENTS.md` unless explicitly agreed separately).
   - If the `kixel_tls_rind` `staticlib` driver is still present, file (or link)
     a GitHub issue tracking its deletion as soon as pure-Rattle TLS 1.3 +
     X.509 over `kixel-ai/rind` crypto primitives is ready.
3. **Verify zero regressions end to end:**
   - Confirm `find crates -name '*.rs'` is empty (and no hand-written Rust
     application or test files remain in the repository).
   - Run `just ci`, `snek rs verify-package`, `nix build .#kixel --no-link`,
     and native Linux `nix flake check`.

Tests: `just ci`, `snek rs verify-package`, `snek release plan`,
`nix build .#kixel --no-link`, and native Linux `nix flake check`.

## Hosts

- linux - runs full `just ci`, `snek rs verify-package`, and KVM `nix flake check`
- nix - verifies flake build and NixOS checks after removing Rust workspace files

## Required

- [Rewrite kixel-test-client in native Rattle and cut Nix, OCI, and releases over](/quest/m3/native-test-client-and-packaging.md) - ensures Nix, OCI, and release pipelines run on native Rattle binaries before deleting `crates/`
- [Port kixel-00 1:1 stream tunnels and datagram flows to native Rattle](/quest/m3/rattle-kixel-00-stream-datagram.md) - ensures `kixel-00` is pure Rattle before publishing via `snek release`

## Waiting

- moq-dev/moq: `kixel-00`'s direct `mir2rs` wire dependencies (e.g. `moq-net`) are published on crates.io without private `_kixel` feature gates (deleting `crates/kixel` does not wait on publishing `moq-relay`, `moq-tokio`, `kio`, or `moq-stats` for the deleted Rust binary). Check: crates.io serves the `kixel-00` wire dependency releases needed by `snek rs verify-package`.
- kixel-ai/snek: [kixel-ai/snek#945](https://github.com/kixel-ai/snek/issues/945) (pure-Rattle `snek release` publishing without a checked-in Cargo workspace), [kixel-ai/snek#960](https://github.com/kixel-ai/snek/issues/960) (`mir2rs` cross-crate dependency linking so `kixel-00` shares types with upstream `moq-*` `mir2rs` crates), and [kixel-ai/snek#972](https://github.com/kixel-ai/snek/issues/972) (if `kixel-00` is materialized from a multi-crate `library.toml`). Check: `snek rs verify-package` and `snek release plan` succeed on `kixel-00` with zero checked-in Cargo workspace.

## Related

- [Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases](/quest/m3/stable-moq-deps.md) - upgrades `crates/kixel` while the Rust binary still exists, without blocking Rust retirement if Wave 2 arrives first
