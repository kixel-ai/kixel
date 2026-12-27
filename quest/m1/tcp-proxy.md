# [M] Explicit 1:1 TCP proxying over kixel-net streams

## Goal

Add explicit port/path `1:1` TCP proxying to `kixel` over `kixel_net::stream`
(`DIAL`), letting a node expose a local TCP service on a mesh path (such as SSH
or HTTP) and another node bind a local TCP listener that dials that path across
local peers or `kixel.ai` relays—enforcing `moq-auth` `dial` and `accept`
grants with zero relay caching.

Non-goals: UDP datagram proxying (owned by [udp-proxy.md](/quest/m1/udp-proxy.md));
a TUN device, virtual IPs, or MagicDNS; custom RPC/action SDKs, `.kixel/offer`
registries, or HTTP/gRPC transcoding; or E2EE beyond transport TLS / inner
application TLS/SSH.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Explicit port/path TCP proxying first, no TUN device.** ✅ Exposes and
  dials TCP services directly over `moq-relay`'s already-built
  `kixel_net::stream` tunnels (`Cluster::tunnels()`), keeping the binary tiny,
  unprivileged, and cross-platform (rejected: bundling UDP into the same PR;
  building a TUN/virtual-IP interface in `m1`).

Implementation guidance:

1. **Expose (accept) side:**
   - Support exposing one or more local TCP targets via config (`[[expose]]`)
     or CLI (`kixel expose <path> <host:port>` / `--expose <path>=<host:port>`):
     calls `Tunnels::accept(Claim)` on `<path>`, accepts each dialed
     `kixel_net::stream`, opens a TCP connection to `<host:port>`, and pumps
     bytes bidirectionally with clean half-close (`shutdown`) and reset
     propagation.
   - Bound concurrent forwarded connections and dial timeouts so hostile or
     slow peers cannot exhaust file descriptors or memory.
2. **Dial (listen) side:**
   - Support local TCP listeners via config (`[[dial]]`) or CLI
     (`kixel dial <path> --listen <bind-addr>` / `--dial <bind-addr>=<path>`):
     accepts local TCP connections, calls `Tunnels::dial(Dial)` for `<path>`,
     and bridges bytes bidirectionally with half-close and error propagation.
   - Refuse non-loopback `--listen` unless explicitly opted in (safe default).
3. **Grant enforcement and multi-hop routing:**
   - Rely on `moq-relay`'s native `dial` and `accept` grant checks so a node
     without `accept` on `<path>` cannot claim it and a node without `dial`
     cannot reach it.
   - Keep TCP payloads opaque (no framing, no HTTP parsing, no custom caller
     headers).

Tests: integration tests across two peered `kixel` nodes (and across an
upstream relay hop) verifying: bidirectional TCP streaming (including large
payloads exercising backpressure), half-close (EOF one direction while reading
the other), remote reset/refused target error handling, `dial`/`accept` grant
refusal, and bounded concurrency under connection bursts.

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node embedding `moq-relay --kixel` and `Cluster::tunnels()`

## Related

- [Explicit 1:1 UDP datagram proxying over kixel-net datagrams](/quest/m1/udp-proxy.md) - extends the same `expose`/`dial` surface to UDP datagram flows
