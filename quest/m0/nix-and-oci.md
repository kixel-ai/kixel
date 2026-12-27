# [M] Add Nix flake and OCI release pipeline

## Goal

Ship reproducible packaging and release distribution in `m0`: a `flake.nix`
providing the dev shell and `.#kixel` package, plus a tag-triggered release
workflow publishing Linux/macOS binaries and a minimal multi-arch
`ghcr.io/kixel-ai/kixel` OCI image.

Non-goals: the NixOS `services.kixel` module and VM boot test (owned by
[nixos-service.md](/quest/m1/nixos-service.md), once `kixel` is a real
long-running daemon with `--config`); cloud-provider Terraform/OpenTofu
modules; GPU worker pools; or bundling media/robotics connectors inside the
core container image.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Include Nix flake and OCI release pipeline in `m0`.** ✅ Matches how
  `kixel` nodes are built and distributed into LANs, venues, VPCs, and fleets
  from the first testable release (rejected: deferring Nix/OCI to `m1`/`m2`;
  shipping Cargo-only without Nix).
- **Split the NixOS service module + VM check into `m1` after
  [in-network-cache.md](/quest/m1/in-network-cache.md).** ✅ Avoids authoring
  speculative systemd options and a stub VM check before the long-running node
  and `--config` exist (reviewed in PR #1).

Implementation guidance:

1. **Nix flake (`flake.nix`, `nix/`):**
   - `devShells.default`: Rust toolchain, `just`, `cargo-nextest`, and `pkg-config`.
   - `packages.kixel` / `packages.default`: builds the `kixel` binary from the
     workspace with `Cargo.lock`.
2. **OCI image and release workflow (`.github/workflows/release.yml`):**
   - Minimal scratch/distroless OCI image (`linux/amd64`, `linux/arm64`)
     containing only the `kixel` binary and CA certs, published to
     `ghcr.io/kixel-ai/kixel` on `v*` tags alongside GitHub Release tarballs
     for Linux (`x86_64`, `aarch64`) and macOS (`aarch64`).
   - Add a smoke test verifying the built OCI image runs `kixel --version`
     cleanly.

Tests: `nix build .#kixel` and container smoke test pass cleanly.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the Cargo workspace and `kixel` binary target

## Related

- [Add NixOS services.kixel module and VM boot check](/quest/m1/nixos-service.md) - adds `nixosModules.default` and `checks.nixos` once the long-running node exists
