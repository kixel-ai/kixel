# [M] Expose N:1 anycast PUBLISH/LISTEN on kixel nodes

## Goal

Expose `moq-relay`'s `N:1` anycast push/listen routing (`moq_net::link::push`)
in `kixel`'s configuration and node limits so many producers (metrics,
telemetry, or ingest clients) can push tracks to the nearest `listen` consumer
across local peers and `kixel.ai` without announce gossip storms.

Non-goals: `N:M` push soup, first-relay splice/tee, or a custom distributed
pipeline/compute SDK.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Defer `N:1` anycast exposure to `m2` until a real workload pulls it.** ✅
  Keeps `m1` tightly scoped to the in-network cache and `1:1` TCP/UDP `DIAL`
  proxy while tracking [VISION.md](/VISION.md)'s `N:1` `PUBLISH`/`LISTEN`
  capability once `m1` ships (rejected: widening `m1` before a real `N:1`
  workload pulls it).

Implementation guidance:

- Wire `moq-relay`'s `kixel` push/listen limits (`pushes`, `push_groups`,
  `push_buffer`) into `kixel`'s config/CLI with safe defaults.
- Ensure `moq-auth` `push` and `listen` grants pass cleanly across local client
  and peer links (with explicit outbound `Peer::with_push` / `Peer::with_listen`
  defaulting to empty = none).
- Add end-to-end integration tests: N local producers pushing tracks to a
  single nearest `listen` consumer through a `kixel` node (verifying zero
  broadcast announcements are gossiped), failover to a backup listener on
  disconnect, and directional `push`/`listen` grant refusal.

Tests: Rust integration tests covering anycast routing, failover, bounded
buffers, and grant enforcement, plus `just check`.

## Waiting

- Maintainer: Confirm the first real `N:1` workload (such as fleet telemetry, metrics ingest, or agent discovery) pulling `PUBLISH`/`LISTEN` once `m1` ships.
  - Keep parked (Recommended) - stay on cache + `1:1` TCP/UDP `DIAL` until a real `N:1` user appears
  - Unblock and build `N:1` anycast exposure - expose `moq-relay`'s push/listen routing on `kixel` nodes

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node embedding `moq-relay` (`_kixel`)
