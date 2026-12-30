# [M] Explicit 1:1 UDP datagram proxying over kixel-net datagrams

## Goal

Extend `kixel`'s explicit `expose`/`dial` proxying to carry `1:1` UDP datagram
flows over `moq-relay`'s `kixel_net::datagram` (`DIAL`) support, so loss-tolerant
UDP protocols (such as MAVLink, WireGuard, or game/media UDP sockets) can
traverse local peers and `kixel.ai` relays without head-of-line blocking.

Non-goals: TUN/virtual IP interfaces; STUN/ICE NAT hole punching; IP
fragmentation beyond QUIC datagram MTU; or custom protocol translation (local
device bridges live in [local-bridges.md](/quest/m2/local-bridges.md); robotics
bridges live in [`moq-dev/robots`](https://github.com/moq-dev/robots)).

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Split UDP datagram proxying into its own `m1` quest after TCP.** ✅ Keeps
  TCP proxying independently landable while reusing the exact same CLI/config
  grammar (`expose`/`dial`) and waiting cleanly on `moq-relay` exposing public
  datagram accept/dial methods on `kixel::Tunnels`
  ([moq-dev/moq#14639](https://github.com/moq-dev/moq/issues/14639)) (rejected:
  coupling TCP and UDP into one `[L]` PR; improvising a loopback link around
  private `Tunnels::flows`).

Implementation guidance:

1. **Expose (accept) side:**
   - Accept UDP targets on the same `expose` surface (e.g. `udp://<host:port>`
     scheme or `protocol = "udp"` in `[[expose]]`): claim `<path>` via
     `Tunnels`'s public datagram accept method
     ([moq-dev/moq#14639](https://github.com/moq-dev/moq/issues/14639)),
     allocate a dedicated connected/bound local UDP socket per accepted
     `kixel_net::datagram` flow, and forward datagrams bidirectionally until
     the flow closes or goes idle.
2. **Dial (bind) side:**
   - Accept UDP bind addresses on `dial` (`kixel dial <path> --bind udp://<bind-addr>`,
     `--dial udp://<bind-addr>=<path>`, and `[[dial]]` with `protocol = "udp"`),
     enforcing the same **loopback-only default** (requiring explicit opt-in
     for non-loopback binds across every form).
   - Maintain a bounded session table mapping each local client `SocketAddr` to
     one dialed `kixel_net::datagram` flow, with explicit max-session cap and
     idle timeout eviction so a spoofed UDP flood cannot exhaust sockets or
     flows.
3. **MTU, loss, and directional grant semantics:**
   - Enforce QUIC datagram max payload size loudly (drop + log/metric oversized
     packets cleanly rather than panicking or silently corrupting) and bound
     per-flow send queues.
   - Enforce directional `dial`/`accept` grants on both inbound (`Admission`)
     and outbound (`Peer::with_dial`/`with_accept`, defaulting to empty = none)
     links, matching [tcp-proxy.md](/quest/m1/tcp-proxy.md).

Tests: integration tests across two peered `kixel` nodes (and through an
embedded upstream `moq-relay --kixel`) verifying: bidirectional UDP packet
delivery, multiple distinct local UDP clients isolated into independent flows,
idle session cleanup, max-session cap under flood, oversized-datagram handling,
loopback-only enforcement across all bind forms, and `dial`/`accept` refusal in
**both** connection directions.

## Waiting

- moq-dev/moq: [moq-dev/moq#14639](https://github.com/moq-dev/moq/issues/14639) exposes public datagram `accept`/`dial` methods on `moq_relay::kixel::Tunnels` (beside byte-stream `accept`/`dial`). Check: public datagram accept/dial API exists on `moq_relay::kixel::Tunnels` on `moq-dev/moq` `main`.

## Required

- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - establishes the `expose`/`dial` CLI, config grammar, and directional grant enforcement
