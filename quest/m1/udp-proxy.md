# [M] Explicit 1:1 UDP datagram proxying over kixel-net datagrams

## Goal

Extend `kixel`'s explicit `expose`/`dial` proxying to carry `1:1` UDP datagram
flows over `moq-relay`'s `kixel_net::datagram` (`DIAL`) support, so loss-tolerant
UDP protocols (such as MAVLink, WireGuard, or game/media UDP sockets) can
traverse local peers and `kixel.ai` relays without head-of-line blocking.

Non-goals: TUN/virtual IP interfaces; STUN/ICE NAT hole punching; IP
fragmentation beyond QUIC datagram MTU; or custom protocol translation (owned
by [local-bridges.md](/quest/m2/local-bridges.md)).

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Split UDP datagram proxying into its own `m1` quest after TCP.** ✅ Keeps
  TCP proxying independently landable while reusing the exact same CLI/config
  grammar (`expose`/`dial`), taking advantage of `moq-relay`'s existing
  `kixel_net::datagram` flow support on `moq-dev/moq` `main` (rejected:
  coupling TCP and UDP into one `[L]` PR).

Implementation guidance:

1. **Expose (accept) side:**
   - Accept UDP targets on the same `expose` surface (e.g. `udp://<host:port>`
     scheme or `protocol = "udp"` in config): claim `<path>` on `moq-relay`'s
     datagram switch, allocate a dedicated connected/bound local UDP socket per
     accepted `kixel_net::datagram` flow, and forward datagrams bidirectionally
     until the flow closes or goes idle.
2. **Dial (listen) side:**
   - Accept UDP bind addresses on `dial` (e.g. `udp://<bind-addr>`): maintain a
     bounded session table mapping each local client `SocketAddr` to one dialed
     `kixel_net::datagram` flow, with explicit max-session cap and idle timeout
     eviction so a spoofed UDP flood cannot exhaust sockets or flows.
3. **MTU and loss semantics:**
   - Enforce QUIC datagram max payload size loudly (drop + log/metric oversized
     packets cleanly rather than panicking or silently corrupting) and bound
     per-flow send queues.

Tests: integration tests across two peered `kixel` nodes (and through an
upstream relay) verifying: bidirectional UDP packet delivery, multiple distinct
local UDP clients isolated into independent flows, idle session cleanup,
max-session cap under flood, oversized-datagram handling, and `dial`/`accept`
grant enforcement.

## Required

- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - establishes the `expose`/`dial` CLI and config grammar
