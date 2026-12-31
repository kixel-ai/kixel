# [S] Static Linux releases and non-redundant Nix CI

## Goal

Build statically linked Linux release binaries (`x86_64`, `aarch64`) for GitHub
Release tarballs and a minimal `distroless/static` multi-arch OCI image in
`.github/workflows/release.yml`, and tighten `.github/workflows/flake.yml` with
concurrency cancellation and no duplicate test execution.

Non-goals: changing macOS release packaging, adding new target architectures,
or adding the NixOS `services.kixel` module and VM boot check (owned by
[nixos-service.md](/quest/m1/nixos-service.md)).

## Plan

Decided 2026-12-30 with the maintainer (`/quest-plan`, 24h audit follow-up):

- **Build static Linux binaries for tarballs + `distroless/static` OCI, add
  `flake.yml` concurrency cancellation, and avoid double-running Cargo tests in
  CI.** ✅ Makes Linux release tarballs truly portable drop-in binaries across
  Ubuntu 22.04, Debian 12, RHEL 9, and Alpine (instead of linking against
  `ubuntu-24.04`'s glibc 2.39), aligns release artifacts with `flake.nix`'s
  static Linux package, and stops stale Nix builds from piling up on pushes
  (rejected: fixing CI only while keeping dynamic glibc 2.39 tarballs; leaving
  `release.yml` and `flake.yml` as-is).

Implementation guidance:

1. **Static Linux release binaries and `distroless/static` OCI (`.github/workflows/release.yml`):**
   - Build `linux-x86_64` and `linux-aarch64` release binaries statically
     (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` or Nix
     `pkgsStatic` on hosted Linux runners) and assert in the workflow that each
     built Linux binary has no dynamic libc dependency (e.g., `file` / `ldd`
     check).
   - Switch the OCI base image from `gcr.io/distroless/cc-debian13:nonroot` to
     a digest-pinned `gcr.io/distroless/static-debian13:nonroot` image, using
     distroless's own CA bundle rather than overwriting
     `/etc/ssl/certs/ca-certificates.crt` from the runner host.
   - Smoke-test the built image/binary natively on hosted runners (no
     `qemu-user`/binfmt emulation): verify `kixel --version` matches the
     release tag with its leading `v` and any `-suffix` stripped (preserving
     commit `0ddb1e8` so prerelease tags like `v0.1.0-rc.1` pass against
     `kixel 0.1.0`) before pushing.
2. **Nix CI and bump hygiene (`.github/workflows/flake.yml`, `flake.nix`, `justfile`):**
   - Add a `concurrency` group (`cancel-in-progress: true`) to
     `.github/workflows/flake.yml` matching `.github/workflows/check.yml` so
     superseded pushes cancel in-flight Nix builds.
   - Avoid running the full Cargo test suite twice in CI (once in `check.yml`
     and again inside `nix build .#kixel`): verify reproducible static Nix
     packaging in `flake.yml` without duplicating `cargo test` (for example,
     exposing a `doCheck = false` CI build check or overriding `doCheck` in
     `flake.yml` while keeping `nix build .#kixel` intact).
   - Update `justfile`'s `moq-bump` recipe to include `kio` (`dev-dependencies`)
     alongside the other `moq-dev/moq` crates so `Cargo.lock` stays on a single
     `moq-dev/moq` revision, and document/verify updating `flake.nix`'s
     `outputHashes` when bumping.

Tests: `nix build .#kixel`, static-linking verification on the produced Linux
binary, `quest check`, and green `Check` and `Nix` workflows on the PR.

## Related

- [Add NixOS services.kixel module and VM boot check](/quest/m1/nixos-service.md) - builds on `flake.nix` to add `nixosModules.default` and `checks.nixos`
