# [S] Publish P-256 signed SHA256SUMS on GitHub Releases

## Goal

Update `.github/workflows/release.yml` so every `v*` tag release publishes a
canonical `SHA256SUMS` file and a P-256 ECDSA signature (`SHA256SUMS.sig`)
alongside the static Linux musl (`linux-x86_64`, `linux-aarch64`) and
`macos-aarch64` `.tar.gz` tarballs on GitHub Releases, so
`curl -fsSL https://kixel.ai/install | sh` can download directly from public
GitHub Releases and verify signatures against `kixel.ai`'s `RELEASE_KEYS`
without Cloudflare R2 release mirroring.

Non-goals: uploading release binaries to Cloudflare R2 (`kixel-releases`),
adding Homebrew/apt/dnf/crabx release jobs (deferred until pulled), or cutting
the `v0.1.0` tag itself (owned by [release-v0-1-0.md](/quest/m1/release-v0-1-0.md)).

## Plan

Decided 2026-12-31 (maintainer, `/quest-plan`):

- **Host releases on public GitHub Releases with P-256 `SHA256SUMS.sig`
  verification in `kixel.ai/install`.** ✅ `kixel-ai/kixel` is public, so
  GitHub Releases eliminates R2 bucket mirroring and R2 upload credentials while
  keeping cryptographic signature verification via a single
  `RELEASE_SIGNING_KEY` secret matching `kixel.ai`'s `RELEASE_KEYS` (rejected:
  unsigned `SHA256SUMS` over HTTPS alone; mirroring binaries to Cloudflare R2
  `kixel-releases`).
- **Ship `curl | sh`, Docker (`ghcr.io/kixel-ai/kixel`), and Nix for `v0.1`.**
  ✅ All three already exist or need only signing/script alignment; defer
  Homebrew/apt/dnf/crabx until pulled (rejected: adding Homebrew and `crabx`
  publishing pipelines before `v0.1.0`).

Implementation guidance:

1. **Generate and sign `SHA256SUMS` in `.github/workflows/release.yml`:**
   - In the `release` job, after downloading `dist/kixel-${RELEASE_TAG}-*.tar.gz`,
     generate deterministic `dist/SHA256SUMS` over the sorted tarball filenames
     using `<64-hex-sha256>  <filename>` format (bare asset filenames matching
     the GitHub Release downloads: `kixel-${RELEASE_TAG}-linux-x86_64.tar.gz`,
     `kixel-${RELEASE_TAG}-linux-aarch64.tar.gz`,
     `kixel-${RELEASE_TAG}-macos-aarch64.tar.gz`).
   - Fail loud before pushing OCI `:latest` or creating the GitHub Release if
     `secrets.RELEASE_SIGNING_KEY` is missing or empty.
   - Sign `dist/SHA256SUMS` into `dist/SHA256SUMS.sig` via
     `openssl dgst -sha256 -sign` using `RELEASE_SIGNING_KEY` (P-256 ECDSA
     private key PEM, never written to a tracked path or printed in logs), then
     derive the public key (`openssl pkey -pubout`) and self-verify
     `openssl dgst -sha256 -verify` before publishing.
   - Attach `dist/SHA256SUMS` and `dist/SHA256SUMS.sig` alongside
     `dist/*.tar.gz` in `gh release create`, keeping the existing static-binary
     checks and multi-arch `ghcr.io/kixel-ai/kixel` OCI publish intact.
2. **Test the signing/checksum helper locally in CI:**
   - Extract the checksum + P-256 sign/verify logic into a small POSIX shell
     script (or helper invoked by `release.yml`) and verify it in CI with an
     ephemeral `openssl ecparam -name prime256v1 -genkey` test keypair so
     checksum formatting and signature verification regressions fail on PRs
     rather than only when tagging a release.

Tests: local/CI smoke test generating `SHA256SUMS` + `SHA256SUMS.sig` with a
throwaway P-256 keypair and verifying both valid signatures and tampered
tarballs/signatures, plus `just check`.

## Related

- [Cut and verify kixel v0.1.0 release](/quest/m1/release-v0-1-0.md) - cuts the first tagged release using this workflow
