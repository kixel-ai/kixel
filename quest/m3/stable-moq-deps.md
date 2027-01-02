# [S] Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases

## Goal

Publish the extracted `kixel-00` `mir2rs` library crate via `snek release`
(once [extract-kixel-net.md](/quest/m2/extract-kixel-net.md) lands), replace
all `git = "https://github.com/moq-dev/moq.git", branch = "main"` and unstable
`_kixel` feature dependencies in `crates/kixel/Cargo.toml` and
`crates/kixel-test-client/Cargo.toml` with published semver `crates.io`
versions (covering `kio`, `kixel-net`, `moq-auth`, `moq-crypto`, `moq-json`,
`moq-net`, `moq-relay`, `moq-stats`, and `moq-tokio`), remove `flake.nix`'s
`outputHashes` git-dependency workaround and `just moq-bump` git-pin helper,
and verify `snek rs verify-package` / `cargo package --locked` succeed cleanly
for the published library crates.

Non-goals: vendoring `moq-dev/moq` sources into this repository; publishing a
permanent `crates.io` binary crate for `cargo install kixel` (decided
2027-01-01: ship the `kixel` binary natively via GitHub Releases,
`kixel.ai/install`, OCI, and Nix, and publish only reusable `mir2rs` library
crates on `crates.io`); cutting `kixel` `v1.0.0`; or blocking `m1`/`v0.1.0` on
upstream `crates.io` releases.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit):

- **Add a dedicated `[S]` `m2` quest to graduate `kixel` off `moq-dev/moq`
  git-main `_kixel` pins onto published crates.io releases once `kixel-00`
  stabilizes.** ✅ Keeping 7 crates pinned to `branch = "main"` with `_kixel`
  blocks `cargo install kixel` / crates.io publishing and requires manual
  `Cargo.lock` + `flake.nix` `outputHashes` synchronization on every upstream
  breaking change (rejected: leaving git-main dependencies unscheduled).

Decided 2027-01-01 with the maintainer (`/quest-plan`, Rattle/snek rewrite —
supersedes the `cargo install kixel` goal above):

- **Publish `kixel-00` as a `snek`/`mir2rs` library crate via `snek release`
  and drop `cargo install kixel` on `crates.io` in favor of native binary
  distribution (GitHub Releases, `kixel.ai/install`, OCI, Nix).** ✅ Aligns
  `m2` graduation with `m3`'s zero-Rust binary retirement while keeping Rust
  library consumers served cleanly via `snek rs materialize` + `snek release`,
  and publishes only `kixel-00` without speculative `kixel-core` crates.io
  baggage (rejected: publishing `crates/kixel` as a permanent Cargo binary
  crate; publishing an unconsumed `kixel-core` crate).

Implementation guidance:

1. **Publish the extracted `kixel-00` `mir2rs` library crate first:**
   - Materialize and verify the extracted `kixel-00` Rattle crate created by
     [extract-kixel-net.md](/quest/m2/extract-kixel-net.md) with
     `snek rs materialize` and `snek rs verify-package`, and publish its semver
     release to `crates.io` via `snek release`.
2. **Switch remaining Rust `moq-dev/moq` dependencies to semver `crates.io`
   versions (skip if `retire-rust-and-publish-mir2rs-crates.md` already retired
   `crates/kixel` and `crates/kixel-test-client`):**
   - If `crates/kixel/Cargo.toml` and `crates/kixel-test-client/Cargo.toml`
     still exist, update them from
     `git = "https://github.com/moq-dev/moq.git", branch = "main"` (and
     `features = ["_kixel"]`) to published `crates.io` versions of `kio`,
     `kixel-net` (its generic upstream crate, if still directly imported),
     `moq-auth`, `moq-crypto`, `moq-json`, `moq-net`, `moq-relay`, `moq-stats`,
     and `moq-tokio`.
   - Remove the `outputHashes` map from `flake.nix` and `nix/test.nix` once no
     git dependencies remain in `Cargo.lock`, and retire or simplify
     `justfile`'s `moq-bump` recipe.
3. **Verify library packaging and builds end to end:**
   - Run `snek rs verify-package` (and `cargo package --locked` on `kixel-00`)
     and verify no git or unpublished path dependencies block publishing.
   - If `crates/kixel` still exists, verify `just ci`,
     `nix build .#kixel --no-link`, and native Linux `nix flake check` pass
     cleanly on the regenerated `Cargo.lock`; if `crates/` has already been
     retired, completion requires only publishing `kixel-00` via `snek release`
     and verifying `snek rs verify-package` + `just ci`.

Tests: `just ci`, `snek rs verify-package`, `nix build .#kixel --no-link`, and
native Linux `nix flake check`.

## Hosts

- linux - `nix flake check` verifies the Nix package and VM test after removing `outputHashes`
- nix - verifies `flake.nix` builds cleanly without `outputHashes`

## Required

- [Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel](/quest/m2/extract-kixel-net.md) - establishes the final crate boundary and local `kixel-00` Rattle crate before publishing and switching to crates.io
- [Port kixel-00 1:1 stream tunnels and datagram flows to native Rattle](/quest/m3/rattle-kixel-00-stream-datagram.md) - ensures `kixel-00` is pure Rattle before publishing via `snek release`

## Waiting

- moq-dev/moq: `kixel-00` stabilizes and its crates.io dependencies (`moq-net`, plus `kio`, `kixel-net`, `moq-auth`, `moq-crypto`, `moq-json`, `moq-relay`, `moq-stats`, and `moq-tokio` only while `crates/kixel` / `crates/kixel-test-client` still exist) are published on crates.io without private `_kixel` feature gates. Check: crates.io serves the releases needed by `kixel-00` (and by `crates/kixel` if not yet retired) without `features = ["_kixel"]`.
- kixel-ai/snek: [kixel-ai/snek#960](https://github.com/kixel-ai/snek/issues/960) (`mir2rs` cross-crate dependency linking so `kixel-00` shares types with published `moq-*` crates) and [kixel-ai/snek#972](https://github.com/kixel-ai/snek/issues/972) (if `kixel-00` is materialized from a multi-crate `library.toml`). Check: `snek rs verify-package` and `snek release plan` succeed on `kixel-00`.

## Related

- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - consumes `moq-auth` directional `dial`/`accept` grants
- [Retire hand-written Rust crates and publish kixel-00 via snek release](/quest/m3/retire-rust-and-publish-mir2rs-crates.md) - retires the remaining Rust binaries and switches `kixel-00` to pure-Rattle `snek release` publishing
