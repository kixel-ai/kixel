# [S] Harden NixOS secret guards and release archive verification

## Goal

Close the security and release-pipeline gaps audited in PRs `#35` and `#38`
before `v0.1.0`:

1. **NixOS secret-exposure guards (`nix/nixos.nix`, `nix/guards.nix`):**
   unconditionally forbid inline `tokens`/`token` values in `services.kixel.settings`
   even when they start with `/` (fixing the bypass of the existing comment),
   reject URLs containing `userinfo` or `?jwt=` in `services.kixel.settings`,
   `services.kixel.control`, and `services.kixel.extraArgs` at Nix eval time,
   switch the hardcoded `/run/credentials/kixel.service/control-token` path to
   `%d/control-token`, and cover all of these (plus `%` escaping in
   `LoadCredential` and `AF_NETLINK` gating) in `nix/guards.nix`.
2. **Release verification & workflow (`scripts/release-verify.sh`,
   `scripts/release-sign.sh`, `scripts/test-release-sign.sh`,
   `.github/workflows/release.yml`):** make `scripts/release-verify.sh` verify
   every archive against `SHA256SUMS` (and fail on missing or unlisted
   `*.tar.gz` archives), strip `\r` for CRLF safety, route
   `test-release-sign.sh` tamper checks through `release-verify.sh`, preserve
   semver prerelease suffixes in `release.yml`'s `--version` check, narrow the
   Docker build context to `image/`, and avoid publishing GHCR `:latest` before
   the GitHub Release is created.

Non-goals: changing the `services.kixel` option schema; adding new release
targets or channels; or introducing live network fetches into `release-verify.sh`.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Gate `v0.1.0` on closing the NixOS secret-guard bypass and release archive
  verification gaps.** ✅ These are direct pre-release security and integrity
  bugs in the shipped `v0.1.0` NixOS module and release pipeline (rejected:
  shipping `v0.1.0` with the `tokens = [ "/..." ]` store-leak bypass and
  signature-only `release-verify.sh`).

Implementation guidance:

1. **Fix `nix/nixos.nix` and `nix/guards.nix`:**
   - Split `secretNames` into `pathSecretNames` (`auth_key`, `key`, `peer_key`,
     `secret`, `token_file` — must be an absolute path outside `/nix/store`)
     and `neverInlineNames` (`token`, `tokens` — always rejected regardless of
     leading `/`).
   - Add an eval-time check over `cfg.control`, `cfg.extraArgs`, and all
     string/list/attr values in `cfg.settings` rejecting URLs carrying
     `userinfo` (`://...@`) or a `jwt` query parameter (`[?&](jwt|%6[aA]...)`
     or `jwt=` / `&jwt`) so credentials cannot leak into
     `/nix/store/...-kixel.toml` or the systemd unit before runtime refusal.
   - Replace hardcoded `"/run/credentials/kixel.service/control-token"` with
     `"%d/control-token"` (keeping `%` unescaped for systemd's specifier while
     escaping user values) and confirm `nix flake check` (`nixos-control` VM
     test) passes.
   - Extend `nix/guards.nix` to assert rejection of `settings.connect.tokens = [ "/secret" ]`,
     inline `token = "/secret"`, URL `userinfo` / `?jwt=` in `settings`,
     `control`, and `extraArgs`, `% -> %%` escaping in `LoadCredential`, and
     `AF_NETLINK` inclusion/exclusion.
2. **Harden `scripts/release-verify.sh`, `scripts/release-sign.sh`, and
   `scripts/test-release-sign.sh`:**
   - In `scripts/release-verify.sh`: after validating every PEM block and
     verifying `SHA256SUMS.sig`, verify every entry in `SHA256SUMS` against the
     corresponding file in `$dist` (checking 64-char hex digests and exact
     matches) and fail if any `*.tar.gz` in `$dist` is unlisted or any listed
     file is missing. Strip trailing `\r` when parsing PEM lines.
   - In `scripts/release-sign.sh`: replace deprecated `openssl ec` with
     `openssl pkey` for consistency with `release-verify.sh`, and enforce
     64-character lowercase hex digest validation.
   - In `scripts/test-release-sign.sh`: replace the `IFS='  '` parsing quirk,
     route tarball and checksum tamper tests through `scripts/release-verify.sh`
     (verifying each refusal fails when the guard is bypassed), and add
     `release-sign.sh` refusal tests (non-P-256 key, empty `dist`).
3. **Fix `.github/workflows/release.yml`:**
   - Compare `kixel --version` against `kixel ${RELEASE_TAG#v}` directly (do
     not strip `-rc.1` with `%%-*`) so semver prereleases in `Cargo.toml`
     validate accurately.
   - Assert all expected target archives (`linux-x86_64`, `linux-aarch64`,
     `macos-aarch64`) exist in `dist/` before signing.
   - Write `Dockerfile` inside `image/` (copying `LICENSE-MIT` and
     `LICENSE-APACHE` into the image) and pass `image` as the Docker build
     context instead of `.`.
   - Create the GitHub Release as a draft before pushing GHCR tags (including
     `:latest`), then publish the release after the OCI push succeeds so a
     failed release creation cannot leave an orphaned `:latest` tag.

Tests: `./scripts/test-release-sign.sh`, `nix build .#kixel --no-link`, native
Linux `nix flake check` (`nixos-guards`, `nixos`, `nixos-control`), and
`just ci`.

## Hosts

- linux - runs `nix flake check` (`nixos-guards`, `nixos`, `nixos-control`)
- nix - evaluates and builds NixOS guards and VM checks
