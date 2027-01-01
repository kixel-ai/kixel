# [S] Verify release signatures offline against an in-repo public key

## Goal

Replace PR #30's live `curl https://kixel.ai/install` + `awk` scraping of
`^KEYS="..."` in `.github/workflows/release.yml` and `scripts/release-verify.sh`
with offline verification against a committed P-256 public key file in this
repository, so tag releases still refuse a mismatched write-only
`RELEASE_SIGNING_KEY` secret without depending on live `kixel.ai` uptime or
private installer shell-script formatting.

Non-goals: changing the P-256 signing format (`SHA256SUMS` + `SHA256SUMS.sig`),
rotating the active release signing key, or modifying `kixel.ai/install`.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, audit follow-up):

- **Replace live `kixel.ai/install` scraping with a committed release public
  key file in-repo so `release.yml` verifies `RELEASE_SIGNING_KEY` offline.** ✅
  Keeps pre-publish mismatch detection for the write-only GitHub secret while
  removing external network flakiness and brittle `awk` coupling to a private
  downstream script (rejected: keeping PR #30's live `curl` + `awk` scrape;
  reverting PR #30 entirely).

Implementation guidance:

1. **Commit the release verification public key(s) in-repo:**
   - Add a committed PEM public key file (e.g. `release-signing.pub` at repo
     root or `scripts/release-signing.pub`) containing the active P-256
     `-----BEGIN PUBLIC KEY-----` block(s) matching `kixel.ai/install` and
     `RELEASE_SIGNING_KEY`.
   - Support multiple concatenated PEM public key blocks in that file so key
     rotation can keep old and new public keys side by side.
2. **Simplify `scripts/release-verify.sh` to offline PEM verification:**
   - Take `DIST PUBLIC_KEYS_PEM` (no URL fetching, no `KEYS="..."` shell
     scraping).
   - Extract each `-----BEGIN PUBLIC KEY-----` ... `-----END PUBLIC KEY-----`
     block, validate every block with `openssl pkey -pubin -noout` (and verify
     it is a P-256 key), and verify `dist/SHA256SUMS.sig` over
     `dist/SHA256SUMS` against at least one listed key.
   - Fail loud on missing/empty files, zero keys, truncated/unclosed PEM blocks,
     trailing/malformed non-empty content outside PEM blocks, non-P-256 keys,
     or signature mismatch.
3. **Update `.github/workflows/release.yml` and `quest.toml`:**
   - Replace the `curl https://kixel.ai/install` step in `release.yml` with
     `./scripts/release-verify.sh dist <pubkey-file>`.
   - Include the committed public key file in `quest.toml`'s `[tests.release-sign]`
     `paths` list so edits to the key file always run the smoke test.
4. **Update `scripts/test-release-sign.sh`:**
   - Exercise single-key match, multi-key rotation match, mismatched key, empty
     key file, truncated/unclosed PEM block, non-PEM/garbage content, and
     malformed key, asserting each refusal's diagnostic and verifying each
     refusal test fails if its guard is removed.
   - Validate that the committed in-repo public key file itself parses as one
     or more valid P-256 public keys.

Tests: `./scripts/test-release-sign.sh`, `actionlint` (if available) on
`.github/workflows/release.yml`, and `just ci`.

## Related

- [Cut and verify kixel v0.1.0 release](/quest/m1/release-v0-1-0.md) - runs `release.yml` verification before publishing and tests `https://kixel.ai/install` end to end after publishing
