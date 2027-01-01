# [S] Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases

## Goal

Replace all `git = "https://github.com/moq-dev/moq.git", branch = "main"` and
unstable `_kixel` feature dependencies in `crates/kixel/Cargo.toml` and
`crates/kixel-test-client/Cargo.toml` with published semver crates.io versions
(and the local workspace `kixel-00` crate once extracted), remove `flake.nix`'s
`outputHashes` git-dependency workaround and `just moq-bump` git-pin helper,
and verify `cargo package --locked` and `cargo install --path crates/kixel`
succeed cleanly.

Non-goals: vendoring `moq-dev/moq` sources into this repository; cutting
`kixel` `v1.0.0`; or blocking `m1`/`v0.1.0` on upstream crates.io releases.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit):

- **Add a dedicated `[S]` `m2` quest to graduate `kixel` off `moq-dev/moq`
  git-main `_kixel` pins onto published crates.io releases once `kixel-00`
  stabilizes.** ✅ Keeping 7 crates pinned to `branch = "main"` with `_kixel`
  blocks `cargo install kixel` / crates.io publishing and requires manual
  `Cargo.lock` + `flake.nix` `outputHashes` synchronization on every upstream
  breaking change (rejected: leaving git-main dependencies unscheduled).

Implementation guidance:

1. **Switch `Cargo.toml` dependencies to semver crates.io versions:**
   - Update `crates/kixel/Cargo.toml` and `crates/kixel-test-client/Cargo.toml`
     from `git = "https://github.com/moq-dev/moq.git", branch = "main"` (and
     `features = ["_kixel"]`) to published crates.io versions of `kio`,
     `moq-auth`, `moq-crypto`, `moq-net`, `moq-relay`, and `moq-tokio` (plus
     the local/published `kixel-00` crate).
   - Remove the `outputHashes` map from `flake.nix` and `nix/test.nix` once no
     git dependencies remain in `Cargo.lock`, and retire or simplify
     `justfile`'s `moq-bump` recipe.
2. **Verify packaging and builds end to end:**
   - Run `cargo package --package kixel --locked` and verify no git or
     unpublished path dependencies block publishing.
   - Verify `just ci`, `nix build .#kixel --no-link`, and native Linux
     `nix flake check` pass cleanly on the regenerated `Cargo.lock`.

Tests: `just ci`, `cargo package --package kixel --locked`,
`nix build .#kixel --no-link`, and native Linux `nix flake check`.

## Hosts

- linux - `nix flake check` verifies the Nix package and VM test after removing `outputHashes`
- nix - verifies `flake.nix` builds cleanly without `outputHashes`

## Waiting

- moq-dev/moq: `kixel-00` stabilizes and `kio`, `moq-auth`, `moq-crypto`, `moq-net`, `moq-relay`, and `moq-tokio` are published on crates.io without private `_kixel` feature gates. Check: crates.io serves releases of those crates whose public APIs satisfy `crates/kixel` without `features = ["_kixel"]`.

## Related

- [Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel](/quest/m2/extract-kixel-net.md) - settles where `kixel-00` wire crates live before graduating to crates.io
- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - consumes `moq-auth` directional `dial`/`accept` grants
