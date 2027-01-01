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

The signing secret cannot be read back, and today only an install after
publishing would show that it does not match the installer's key. First land a
`release.yml` step that verifies `SHA256SUMS.sig` with the public key in
`https://kixel.ai/install` before anything is pushed or released, failing the job
on a mismatch or a missing key.

Release procedure:

1. Confirm `crates/kixel/Cargo.toml` version is `0.1.0`, `main` passes
   `just check` and `nix flake check`, and `RELEASE_SIGNING_KEY` is configured
   in `kixel-ai/kixel` GitHub Actions secrets matching `kixel.ai`'s release
   verification key.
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

- [Harden TCP and UDP proxy bounds, lifecycle, and target handling](/quest/m1/proxy-hardening.md) - fixes remote UDP expose DoS, accept-before-connect, shutdown leaks, and UDP session/fallback bugs before v0.1.0
- [Harden CLI, config validation, policy admission, and test proofs](/quest/m1/cli-config-policy-hardening.md) - freezes final CLI surface, fixes fail-open cert expiry and silent scope drops, and adds property tests before v0.1.0
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - supplies `--control` and `--control-token-file` needed by kixel.ai Mesh
- [Report node relay totals upstream for kixel.ai Mesh](/quest/m1/node-stats-upstream.md) - publishes `.kixel/node/<id>` totals read by the Mesh dashboard

## Waiting

- kixel.ai: deploy the node control endpoint that [control-client.md](/quest/m1/control-client.md) connects to. Check: a `kixel --control` node enrolls, receives a snapshot, renews, and drops a revoked peer against the live `kixel.ai` endpoint, which refuses a CSR for an IP another live node advertises.
