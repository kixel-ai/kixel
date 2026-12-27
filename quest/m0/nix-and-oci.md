# [M] Add Nix flake, NixOS service module, and OCI release pipeline

## Goal

Ship reproducible packaging and distribution in `m0`: a `flake.nix` providing
the dev shell, `.#kixel` package, and `nixosModules.default` (`services.kixel`
running unprivileged), a NixOS VM boot check, and a tag-triggered release
workflow publishing Linux/macOS binaries and a minimal multi-arch
`ghcr.io/kixel-ai/kixel` OCI image.

Non-goals: cloud-provider Terraform/OpenTofu modules, GPU worker pools, or
bundling media/robotics connectors inside the core container image.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Include Nix flake, NixOS module, and OCI release pipeline in `m0`.** ✅
  Matches how `kixel` nodes are deployed into LANs, venues, VPCs, and fleets
  from the first testable release (rejected: deferring Nix/OCI to `m1`/`m2`;
  shipping Cargo-only without Nix).

Implementation guidance:

1. **Nix flake and NixOS module (`flake.nix`, `nix/`):**
   - `devShells.default`: Rust toolchain, `just`, `cargo-nextest`, and `pkg-config`.
   - `packages.kixel` / `packages.default`: builds the `kixel` binary from the
     workspace with `Cargo.lock`.
   - `nixosModules.default` (`services.kixel`): systemd unit running under a
     dedicated unprivileged `kixel` user (`DynamicUser` or system user,
     `CAP_NET_BIND_SERVICE` optional, config file + `--env-file` secret path,
     never putting tokens in unit args).
   - `checks.nixos`: NixOS VM test verifying `services.kixel` starts cleanly
     and passes a basic health/help check.
2. **OCI image and release workflow (`.github/workflows/release.yml`):**
   - Minimal distroless/scratch or alpine-free OCI image (`linux/amd64`,
     `linux/arm64`) containing only the `kixel` binary and CA certs, published
     to `ghcr.io/kixel-ai/kixel` on `v*` tags alongside GitHub Release tarballs
     for Linux (`x86_64`, `aarch64`) and macOS (`aarch64`).
   - Add a smoke test verifying the built OCI image starts `kixel --version`
     cleanly.

Tests: `nix build .#kixel`, `nix flake check` (on Linux for `checks.nixos`),
and container smoke test pass cleanly.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the Cargo workspace and `kixel` binary target
