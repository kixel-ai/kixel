# [S] Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI

## Goal

Bootstrap the `kixel-ai/kixel` repository with a minimal Rust 2024 workspace
(`kixel` crate and CLI stub), a pinned `moq-dev/moq` Cargo git dependency,
`justfile`, `quest.toml`, concise `AGENTS.md` and `CONTRIBUTING.md`, and
GitHub Actions CI (`.github/workflows/check.yml`) so every subsequent quest can
build, lint, and test cleanly.

Non-goals: implementing relay caching, peering, or proxying (owned by
[m1](/quest/m1/README.md)); Nix flake or OCI release pipelines (owned by
[nix-and-oci.md](/quest/m0/nix-and-oci.md)); the NixOS `services.kixel`
module (owned by [nixos-service.md](/quest/m1/nixos-service.md)); JS/TypeScript
packages; or extracting `kixel-net` from `moq-dev/moq` (owned by
[extract-kixel-net.md](/quest/m2/extract-kixel-net.md)).

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Consume `moq-dev/moq` via Cargo git dependency pinned in `Cargo.lock`.** ✅
  Keeps `kixel-ai/kixel` Rust-only with a clean public `git clone` and zero
  submodule friction (rejected: a `moq/` git submodule).
- **Keep the repository minimal and public-safe.** ✅ Rust-only workspace with
  no web/JS stack and no meta-linter ceremony (consistent with
  [VISION.md](/VISION.md)).

Implementation guidance:

1. **Cargo workspace and `kixel` binary stub:**
   - Root `Cargo.toml` (edition 2024, resolver 3, workspace lints) +
     `rust-toolchain.toml` + `crates/kixel/` (or `rs/kixel/`) building the
     `kixel` binary with a minimal CLI entrypoint (`--help`, `--version`).
   - Depend on `moq-relay`, `moq-tokio`, `moq-auth`, `moq-net`, and `kixel-net`
     from `https://github.com/moq-dev/moq` (`branch = "main"`, exact commit
     pinned in `Cargo.lock`). Enable the private `_kixel` feature on
     `moq-relay` and `kixel-net` (required for `Cluster::tunnels`,
     `kixel::Config`, and `kixel_net::{stream,datagram}`; note in `Cargo.toml`
     that `_kixel` is exempt from semver).
2. **Developer & Quest workflow:**
   - `justfile` with `check`, `fmt`, `clippy`, `test`, and `moq-bump`
     (`cargo update` for `moq-dev/moq` git crates).
   - `quest.toml` wiring fast checks (`quest check`, `cargo fmt --check`,
     `cargo clippy --all-targets -- -D warnings`, `cargo nextest run` /
     `cargo test`).
   - Concise `AGENTS.md` (pointing to `VISION.md` and `quest context`) and
     `CONTRIBUTING.md` (PR expectations, formatting, testing).
3. **CI:**
   - `.github/workflows/check.yml` running format, clippy, tests, and
     `quest check` on PRs and pushes to `main`.

Tests: `just check` and `quest check` pass locally and in `.github/workflows/check.yml`.

## Related

- [Add Nix flake and OCI release pipeline](/quest/m0/nix-and-oci.md) - builds on this workspace for Nix and container packaging
- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - first functional node milestone built on this workspace
