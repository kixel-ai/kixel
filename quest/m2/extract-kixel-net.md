# [L] Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel

## Goal

Separate generic MoQ transport and routing primitives (which stay in
`moq-dev/moq` for `moq-net`, `moq-tokio`, and `moq-relay`) from Kixel's custom
`kixel-00` wire extensions (`1:1` `DIAL` streams/datagrams, `N:1` anycast
`PUBLISH`/`LISTEN` link framing, their Tokio/relay adapters, and
`draft-lcurley-kixel.md`), and move the `kixel-00` extension crate, adapters,
and draft into `kixel-ai/kixel` once upstream decouples them and `kixel-00`
stabilizes, so `moq-dev/moq` never depends back on `kixel-ai/kixel`.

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

This quest is sized `[L]` and kept atomic because moving the `kixel-00` wire
crate, its `N:1` push framing, and its Tokio/relay adapters into
`kixel-ai/kixel` must land together once upstream exposes the decoupling hooks
so `crates/kixel` continues compiling without duplicate wire types.

Implementation guidance:

1. **Map every upstream `kixel-00` touchpoint before migrating:**
   - At the current `moq-dev/moq` pin (`eab0fa3`), four upstream crates consume
     the `kixel-00` modules directly:
     - `rs/kixel-net`: `_kixel`-gated `link`, `stream`, `datagram`, and `ALPN`
       (moves to `kixel-ai/kixel`), alongside generic `transport::poll`,
       sans-IO routing, and `identity` (stays in `moq-dev/moq`).
     - `rs/moq-net`: enables `kixel-net/_kixel` unconditionally, stores
       `kixel_net::link::Control` in `src/session.rs`, and hosts `N:1` push
       framing in `src/link/push*` (session hook stays in `moq-net`; `N:1`
       push framing moves to `kixel-ai/kixel`).
     - `rs/moq-tokio`: hosts `src/link/` (`link.rs`) behind `_kixel` (transport
       extension hook stays in `moq-tokio`; `kixel-00` link adapter moves to
       `kixel-ai/kixel`).
     - `rs/moq-relay`: hosts `src/kixel/` (`kixel.rs`) behind `_kixel` (relay
       extension hook stays in `moq-relay`; `kixel-00` relay integration moves
       to `kixel-ai/kixel`).
   - Align JS/TS package ownership with `@kixel/net` (`moq-dev/moq#15017`) so
     wire-spec and implementation ownership stay clear.
2. **Move `kixel-00` crate, adapters, and specification into `kixel-ai/kixel`:**
   - Once upstream `moq-net`, `moq-tokio`, and `moq-relay` expose generic
     extension hooks and compile without `kixel-net/_kixel`, move the `kixel-00`
     wire crate (including `N:1` push framing, tests, fuzz targets, and
     routing/protocol proofs), the Tokio/relay `kixel-00` adapters, and
     `draft-lcurley-kixel.md` into `kixel-ai/kixel`'s workspace.
   - Update `crates/kixel/Cargo.toml`, `crates/kixel/src/`, and
     `crates/kixel-test-client/Cargo.toml` to consume the local `kixel-00`
     crate on top of upstream's extension hooks with zero duplicate crate
     copies in `Cargo.lock`.
3. **File the companion cleanup issue in `moq-dev/moq`:**
   - Once `kixel-ai/kixel` owns and builds the extracted `kixel-00` crate and
     adapters, file the companion removal issue in `moq-dev/moq` to retire the
     migrated `_kixel` modules and `draft-lcurley-kixel.md`.

Tests: `just ci`, `nix build .#kixel --no-link`, native Linux
`nix flake check`, and `cargo tree -d` confirming no duplicate `kixel-net` /
`moq-*` versions.

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test after updating `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: `kixel-00` wire format stabilizes, `rs/kixel-net` drops its private `_kixel` gate for a clean split from generic poll/router primitives, and `rs/moq-net`, `rs/moq-tokio`, and `rs/moq-relay` expose public extension hooks so all three compile without depending on `kixel-00` wire modules (`kixel-net/_kixel`, `link::Control`, `src/link/push*`, `src/link.rs`, `src/kixel.rs`). Check: on `moq-dev/moq` `main`, `moq-net`, `moq-tokio`, and `moq-relay` build cleanly without `kixel-net/_kixel` and expose the extension hooks needed to mount `kixel-00` externally.

## Related

- [Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases](/quest/m2/stable-moq-deps.md) - publishes the extracted `kixel-00` crate and switches all `moq-dev/moq` dependencies to crates.io
