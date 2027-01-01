# [S] Retire hand-written Rust crates and publish mir2rs library crates via snek release

## Goal

Delete all remaining hand-written Rust application and test code in
`crates/kixel` and `crates/kixel-test-client` (plus Rust-only workspace
scaffolding no longer needed once native Rattle owns the `kixel` and
`kixel-test-client` binaries), configure `snek rs materialize` +
`snek rs verify-package` + `snek release` publishing for `kixel-ai/kixel`'s
reusable `mir2rs` library crates (`kixel-00` wire crate and `kixel-core`
covering `kixel_hash`, `kixel_config`, `kixel_policy`, `kixel_control`, and
`kixel_proxy`) on `crates.io`, and verify zero hand-written Rust node/CLI/test
code remains while `just ci`, `nix build .#kixel --no-link`, native Linux
`nix flake check`, and `snek rs verify-package` all pass cleanly.

Non-goals: keeping a Cargo binary crate for `cargo install kixel` (decided
2027-01-01: ship the `kixel` executable natively via GitHub Releases,
`kixel.ai/install`, OCI, and Nix; publish only reusable `mir2rs` library crates
to `crates.io`); or deleting the narrow `kixel_tls_rind` `staticlib` driver if
pure-Rattle TLS 1.3 + X.509 over `rind` crypto primitives has not yet landed
(track its retirement in a follow-up GitHub issue with an explicit deletion
trigger).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Publish reusable `mir2rs` library crates (`kixel-00` + `kixel-core`) via
  `snek release` and delete the hand-written Rust `crates/kixel` and
  `crates/kixel-test-client` binaries.** ✅ Leaves `kixel-ai/kixel` completely
  off hand-written Rust while external Rust callers still receive semver
  `crates.io` library crates backed by proven Rattle MIR (rejected: retaining a
  thin Rust Cargo binary crate for `cargo install kixel`).

Implementation guidance:

1. **Configure `mir2rs` library crate publishing (`snek.toml`, `rattle/kixel_core/library.toml`, `rattle/kixel_00/`):**
   - Configure `kixel-00` and `kixel-core` (`library.toml` joining
     `kixel_hash`, `kixel_config`, `kixel_policy`, `kixel_control`, and
     `kixel_proxy` with shared type identity and cross-crate `mir2rs` linking
     against published `moq-*` `mir2rs` crates) for `snek rs materialize`,
     `snek rs verify-package`, and `snek release {plan, bump, publish}` with
     zero checked-in generated `.rs` bloat.
   - Verify `snek rs verify-package` builds and tests both materialized library
     crates offline without `snek` and stays well below `crates.io`'s 10 MiB
     tarball limit.
2. **Delete hand-written Rust crates and prune Rust-only scaffolding:**
   - Delete `crates/kixel/` and `crates/kixel-test-client/`, root `Cargo.toml`
     / `Cargo.lock` / `clippy.toml` / `rust-toolchain.toml` (unless scoped
     exclusively to the temporary `kixel_tls_rind` driver subdirectory, kept
     completely isolated from workspace gates).
   - Update `justfile`, `quest.toml`, `.github/workflows/check.yml`,
     `CONTRIBUTING.md`, and `README.md` so CI runs Rattle formatting, proofs,
     native integration tests, `snek rs verify-package`, release-signing smoke
     tests, and `quest check` (without modifying `VISION.md` or `AGENTS.md`
     unless explicitly agreed separately).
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
- [Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases](/quest/m2/stable-moq-deps.md) - settles published crates.io dependency coordinates for `kixel-00` and upstream `moq-*` crates

## Waiting

- kixel-ai/snek: [kixel-ai/snek#972](https://github.com/kixel-ai/snek/issues/972) (`library.toml` multi-crate support in `snek rs materialize` / `verify-package`), [kixel-ai/snek#945](https://github.com/kixel-ai/snek/issues/945) (pure-Rattle `snek release` publishing without a checked-in Cargo workspace), and [kixel-ai/snek#960](https://github.com/kixel-ai/snek/issues/960) (`mir2rs` cross-crate dependency linking so `kixel-00` and `kixel-core` share types with upstream `moq-*` `mir2rs` crates). Check: `snek rs verify-package` and `snek release plan` succeed on `kixel-00` and `kixel-core` with zero checked-in Cargo workspace.
