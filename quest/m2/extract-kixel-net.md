# [M] Move kixel-net and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel

## Goal

Move `rs/kixel-net` and `drafts/draft-lcurley-kixel.md` out of `moq-dev/moq`
into `kixel-ai/kixel` once the `kixel-00` wire format stabilizes, so
`moq-dev/moq` holds only upstream-compatible MoQ (`moq-transport`, relays,
media formats, SDKs) and `kixel-ai/kixel` owns Kixel's custom live-networking
extensions end to end.

Non-goals: moving generic MoQ transport (`moq-lite`, `moq-relay`, `moq-tokio`,
`moq-auth`, `hang`) out of `moq-dev/moq`; or blocking `m0`/`m1` on this move.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Depend on `moq-dev/moq` first, move `kixel-net` later.** ✅ Avoids
  churning two repositories while `kixel-00-wip` is still behind the unstable
  `_kixel` feature in `moq-dev/moq`, while tracking [VISION.md](/VISION.md)'s
  long-term `moq` vs. `kixel` boundary (rejected: moving `kixel-net` up front
  in `m0`/`m1`).

Implementation guidance:

- Audit the exact crate boundary between generic `moq-dev/moq` transport/relay
  primitives and Kixel-specific `1:1` `DIAL` / `N:1` `PUBLISH`/`LISTEN` / mesh
  routing (`kixel-net`).
- Avoid linking two copies of `kixel-net` in the workspace (`moq-net`,
  `moq-tokio`, and `moq-relay` all depend on `kixel-net`): either switch
  `moq-dev/moq` to depend on the published `kixel-net` crate from
  `kixel-ai/kixel` first, or add a `[patch."https://github.com/moq-dev/moq"]`
  (and `[patch.crates-io]`) entry in `kixel-ai/kixel`'s root `Cargo.toml` so
  every crate resolves to the single local `kixel-net` copy.
- Move `rs/kixel-net` (preserving tests, fuzz targets, and routing proofs) and
  `draft-lcurley-kixel.md` into `kixel-ai/kixel`'s Cargo workspace.
- File the companion removal issue in `moq-dev/moq` once `kixel-ai/kixel`
  publishes and consumes its own `kixel-net`.

## Waiting

- moq-dev/moq: `kixel-00` wire format stabilizes and `rs/kixel-net` drops its private `_kixel` feature gate. Check: `rs/kixel-net/Cargo.toml` on `moq-dev/moq` `main` no longer gates `link`/`stream`/`datagram` behind `_kixel`.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - establishes the Rust workspace that will host `kixel-net`
