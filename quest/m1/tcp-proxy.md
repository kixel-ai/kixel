# [M] Explicit 1:1 TCP proxying over kixel-net streams

## Goal

Add explicit port/path `1:1` TCP proxying to `kixel` over `kixel_net::stream`
(`DIAL`), letting a node expose a local TCP service on a mesh path (such as SSH
or HTTP) and another node bind a local TCP listener that dials that path across
local peers or `kixel.ai` relays—enforcing directional `dial` and `accept`
scopes on both inbound and outbound links with zero relay caching.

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
2. **Dial (bind) side:**
   - Support local TCP listeners via config (`[[dial]]`) or CLI
     (`kixel dial <path> --bind <bind-addr>` / `--dial <bind-addr>=<path>`):
     accepts local TCP connections, calls `Tunnels::dial(Dial)` for `<path>`,
     and bridges bytes bidirectionally with half-close and error propagation.
   - Use `--bind` (distinct from the node's QUIC `--listen` flag) and enforce a
     **loopback-only default** across *every* local dial bind form
     (`kixel dial --bind`, `--dial`, and `[[dial]]`), refusing non-loopback
     bind addresses unless explicitly opted in (`--allow-non-loopback` /
     `allow_non_loopback = true`). Never apply this restriction to the node's
     QUIC `--listen` address.
3. **Directional `dial`/`accept` grant enforcement (inbound AND outbound):**
   - Unscoped outbound `moq_relay::cluster::Peer` links allow tunnels
     everywhere by default, and inbound peer tunnel grants come from `kixel`'s
     in-process `moq_relay::auth::Admission`. Therefore:
     - **Outbound (`[[peer]]`, `[[upstream]]`):** explicitly pass
       `Peer::with_dial` and `Peer::with_accept` (defaulting to **empty =
       none** unless configured), so a peer this node dials can never reach an
       exposed service without an explicit `dial` scope.
     - **Inbound (`moq_relay::auth::Admission`):** grant `dial`/`accept`
       prefixes strictly from the verified mTLS peer's `cert_hashes` policy
       entry (never from client JWTs on `[listen]`, unauthenticated callers, or
       revoked certs).
   - Enable `kixel.enabled = true` (node-wide in `moq-relay`) whenever any
     `expose` or `dial` mapping is configured; note that proxying across
     `kixel.ai` relays requires `kixel.ai` relays to enable `[kixel]` at a
     compatible `kixel-00-wip` revision (local peer-to-peer and embedded-relay
     tests run directly against the pinned `moq-relay`).
   - Keep TCP payloads opaque (no framing, no HTTP parsing, no custom caller
     headers).

Tests: integration tests across two peered `kixel` nodes (and across an
embedded upstream `moq-relay --kixel` hop) verifying: bidirectional TCP
streaming (including large payloads exercising backpressure), half-close (EOF
one direction while reading the other), remote reset/refused target error
handling, loopback-only enforcement across `--bind`, `--dial`, and `[[dial]]`,
`dial`/`accept` refusal in **both** connection directions (inbound peer lacking
`dial` AND outbound dialed peer with default empty `dial` unable to reach an
exposed service), and bounded concurrency under connection bursts.

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node embedding `moq-relay`, in-process `Admission`, and scoped `Peer` links

## Related

- [Explicit 1:1 UDP datagram proxying over kixel-net datagrams](/quest/m1/udp-proxy.md) - extends the same `expose`/`dial` surface to UDP datagram flows
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - pushes per-peer/per-upstream `dial`/`accept` scopes dynamically from `kixel.ai`
