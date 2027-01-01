# [XS] Cut and verify kixel v0.1.0 release

## Goal

Tag and publish `kixel` `v0.1.0` on GitHub Releases (static `linux-x86_64`,
`linux-aarch64`, and `macos-aarch64` `.tar.gz` archives + P-256 signed
`SHA256SUMS` and `SHA256SUMS.sig`) and `ghcr.io/kixel-ai/kixel:v0.1.0`
(`:latest`), and verify `curl -fsSL https://kixel.ai/install | sh`, Docker, and
Nix installs end to end so `kixel.ai`'s Mesh dashboard and federation docs can
ship live without a "coming soon" placeholder.

Non-goals: Homebrew, `apt`, `dnf`, or `crabx` channels (deferred until pulled);
`m2` `kixel-net` extraction.

## Plan

Decided 2026-12-31 (maintainer, `/quest-plan`):

- **Ship `v0.1.0` across `curl | sh` (GitHub Releases + P-256 sig), Docker
  (`ghcr.io/kixel-ai/kixel`), and Nix (`github:kixel-ai/kixel`).** ✅ Unblocks
  `kixel.ai`'s live Mesh dashboard and federation docs immediately once `m1`
  lands (rejected: holding `v0.1.0` for Homebrew/`crabx` channels).

Decided 2027-01-01 (maintainer, `/quest-run`):

- **Tag and publish `v0.1.0` unattended once every prerequisite below has
  landed, all checks pass, and `--control` works against the live `kixel.ai`
  endpoint, then verify all three install channels.** ✅ (rejected: holding the
  tag for the maintainer). `RELEASE_SIGNING_KEY` is configured and
  `kixel.ai/install` downloads from GitHub Releases, so both earlier waits are
  cleared.

The signing secret cannot be read back, so `release.yml` verifies
`SHA256SUMS.sig` offline against the committed P-256 public key file in this
repository before anything is pushed or released (see
[release-key-verify.md](/quest/m1/release-key-verify.md)). A mismatch or
malformed key fails the job, and step 3 verifies the live `kixel.ai/install`
channel end to end.

Release procedure:

1. Confirm `crates/kixel/Cargo.toml` version is `0.1.0`, `main` passes
   `just check` and `nix flake check`, `RELEASE_SIGNING_KEY` is configured
   in `kixel-ai/kixel` GitHub Actions secrets, and the committed in-repo
   release public key file matches the active key(s) in
   `https://kixel.ai/install` before tagging.
2. Tag and push `v0.1.0` on `main`, wait for `.github/workflows/release.yml` to
   complete, and confirm the GitHub Release contains all three `.tar.gz`
   archives plus `SHA256SUMS` and `SHA256SUMS.sig`.
3. Verify all three v0.1 install channels end to end:
   - `curl -fsSL https://kixel.ai/install | KIXEL_INSTALL_DIR="$(mktemp -d)" sh`
     verifies `SHA256SUMS.sig` against `kixel.ai`'s release verification key
     and prints `kixel 0.1.0`.
   - `docker run --rm ghcr.io/kixel-ai/kixel:v0.1.0 --version` prints
     `kixel 0.1.0`.
   - `nix run github:kixel-ai/kixel/v0.1.0 -- --version` prints `kixel 0.1.0`.

## Required

- [Report node relay totals upstream for kixel.ai Mesh](/quest/m1/node-stats-upstream.md) - publishes `.kixel/node/<id>` totals read by the Mesh dashboard
- [Trim asymmetric push CLI flags and enforce KIXEL_* env validation](/quest/m1/cli-config-cleanup.md) - settles breaking pre-v0.1.0 CLI flags and unknown `KIXEL_*` env checks before tagging
- [Simplify services.kixel NixOS module and support control enrollment](/quest/m1/nixos-control.md) - settles the pre-v0.1.0 NixOS module API before tagging
- [Verify release signatures offline against an in-repo public key](/quest/m1/release-key-verify.md) - replaces live `kixel.ai/install` scraping in `release.yml` before cutting v0.1.0

## Waiting

- kixel.ai: deploy the node control endpoint. Check: a `kixel --control` node enrolls, receives a snapshot, renews, and drops a revoked peer against the live `kixel.ai` endpoint, which refuses a CSR for an IP another live node advertises.
