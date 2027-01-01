# [M] Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel

## Goal

Separate generic MoQ transport and routing primitives (which stay in
`moq-dev/moq` for `moq-net`, `moq-tokio`, and `moq-relay`) from Kixel's custom
`kixel-00` wire extensions (`1:1` `DIAL` streams/datagrams, `N:1` anycast
`PUBLISH`/`LISTEN` link framing, and `draft-lcurley-kixel.md`), and move the
`kixel-00` crate and draft into `kixel-ai/kixel` once `kixel-00` stabilizes so
`moq-dev/moq` never depends back on `kixel-ai/kixel`.

Non-goals: moving generic MoQ transport, poll traits, or sans-IO routing
primitives (`moq-lite`, `moq-relay`, `moq-tokio`, `moq-auth`, `hang`, or the
shared non-`_kixel` modules currently in `rs/kixel-net`) out of `moq-dev/moq`;
inverting the dependency direction so `moq-dev/moq` depends on
`kixel-ai/kixel`; relying on permanent Cargo `[patch]` overrides; or blocking
`m1`/`v0.1.0` on this move.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Depend on `moq-dev/moq` first, move Kixel wire extensions later.** ✅
  Avoids churning two repositories while `kixel-00-wip` is still behind the
  unstable `_kixel` feature in `moq-dev/moq`, while tracking
  [VISION.md](/VISION.md)'s long-term `moq` vs. `kixel` boundary (rejected:
  moving `kixel-net` up front in `m0`/`m1`).

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit — reshapes
the boundary):

- **Split generic MoQ poll/router primitives (stay in `moq-dev/moq`) from
  `kixel-00` extensions (move to `kixel-ai/kixel` alongside
  `draft-lcurley-kixel.md`) once `kixel-00` stabilizes.** ✅ Upstream
  `rs/kixel-net` currently bundles generic networking primitives (`transport::poll`
  traits, sans-IO path-vector router, identity — depended on by `moq-net`,
  `moq-tokio`, and `moq-relay`) together with `_kixel`-gated `kixel-00-wip`
  (`link`, `stream`, `datagram`, `ALPN`), while `moq-dev/moq#15017` is also
  publishing `@kixel/net`. Splitting generic MoQ primitives from `kixel-00`
  preserves [VISION.md](/VISION.md)'s one-way dependency boundary (`kixel` on
  `moq-dev/moq`, never the reverse) and avoids duplicate crate copies or
  permanent `[patch]` hacks (rejected: moving all of `rs/kixel-net` wholesale
  and having `moq-dev/moq` depend on `kixel-ai/kixel`; dropping the extraction
  and narrowing `VISION.md`).

Implementation guidance:

1. **Audit the exact crate split in `moq-dev/moq`:**
   - Separate the generic networking/routing modules used by standard MoQ
     (`transport::poll`, sans-IO router, identity) from the `kixel-00` wire
     modules (`link`, `stream`, `datagram`, `ALPN`).
   - Confirm how `moq-relay` exposes extension hooks for `kixel-00` without
     `moq-dev/moq` depending on a crate hosted in `kixel-ai/kixel`, and align
     package ownership with `@kixel/net` (`moq-dev/moq#15017`).
2. **Move `kixel-00` crate and specification into `kixel-ai/kixel`:**
   - Move the `kixel-00` extension crate (preserving its tests, fuzz targets,
     and routing/protocol proofs) and `draft-lcurley-kixel.md` into
     `kixel-ai/kixel`'s workspace.
   - Update `crates/kixel/Cargo.toml` and `crates/kixel-test-client/Cargo.toml`
     to consume the local workspace crate with zero duplicate crate copies in
     `Cargo.lock`.
3. **File the companion cleanup issue in `moq-dev/moq`:**
   - Once `kixel-ai/kixel` owns and builds the extracted `kixel-00` crate, file
     the companion removal issue in `moq-dev/moq` to retire the migrated
     `kixel-00` modules and `draft-lcurley-kixel.md`.

Tests: `just ci`, `nix build .#kixel --no-link`, native Linux
`nix flake check`, and `cargo tree -d` confirming no duplicate `kixel-net` /
`moq-*` versions.

## Waiting

- moq-dev/moq: `kixel-00` wire format stabilizes, generic poll/router primitives are cleanly separated from `kixel-00` (`link`/`stream`/`datagram`), and `rs/kixel-net` drops its private `_kixel` feature gate. Check: `rs/kixel-net/Cargo.toml` on `moq-dev/moq` `main` no longer gates `link`/`stream`/`datagram` behind `_kixel` and exposes a clean split from generic `moq-net`/`moq-tokio`/`moq-relay` primitives.

## Related

- [Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases](/quest/m2/stable-moq-deps.md) - publishes and consumes stable semver dependencies once `kixel-00` and the crate split settle
