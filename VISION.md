# Vision

**The next HTTP is live.** `kixel` is the open-source live-networking layer
built on MoQ for everything beyond upstream `moq-transport`: **Tailscale that
fans out**, plus a drop-in in-network cache for `kixel.ai` traffic.

## `moq` vs. `kixel`

- **`moq-dev/moq` = upstream-compatible MoQ.** Generic `moq-transport`,
  relays, media formats, and SDKs that interoperate with standard MoQ.
- **`kixel` = custom live-networking extensions and the node binary.** Anything
  upstream `moq-transport` does not do:
  - **`kixel-net` (`kixel-00-wip`):** `1:1` `DIAL` streams and datagrams
    (including proxying TCP/UDP traffic), `N:1` anycast `PUBLISH`/`LISTEN`, and
    mesh routing.
  - **In-network cache & Tailscale replacement:** Drop the `kixel` binary into
    a LAN, venue, VPC, or robot fleet to cache and fan out `kixel.ai` traffic
    locally (one upstream copy, zero per-viewer uplink tax), peer directly
    between local nodes, and proxy TCP/UDP traffic.
  - **Thin local bridges:** Minimal connectors for bringing local devices
    (cameras, mics) onto the mesh as needed. Robotics bridges (ROS 2, MAVLink,
    LeRobot) live in [`moq-dev/robots`](https://github.com/moq-dev/robots) and
    speak standard MoQ to a local `kixel` node or any `moq-relay`.

## Architecture and focus

- **`kixel.ai` is the control panel.** Clean slate: `kixel.ai` tells each
  `kixel` node which nodes to connect to and hands out its auth credentials.
  Treat `kixel` as the fast, simple local data plane and cache for `kixel.ai`.
- **Zero subscribers = zero cost.** Keep pub/sub lazy and demand-driven across
  local relays and the CDN; prefer `N:1` anycast `PUBLISH`/`LISTEN` over
  announce gossip storms.
- **Radical simplicity.** Keep the binary and wire surface small and focused.
  Delete speculative machinery rather than hardening it.

## Non-goals

- **No built-in control plane or E2EE:** Coordination and auth live in
  `kixel.ai`; no standalone control-plane server, offline PKI, delegated
  signers, or end-to-end encryption.
- **No NAT traversal or complex overlay math:** No STUN, TURN, ICE, UDP hole
  punching, or Chord rings — direct local/private peering on the LAN, remote
  traffic through relays and `kixel.ai`.
- **No robotics protocol stacks:** ROS 2/DDS, MAVLink, and LeRobot bridges
  live in [`moq-dev/robots`](https://github.com/moq-dev/robots); `kixel` stays
  the payload-agnostic per-device networking daemon.
- **No speculative wire or ceremony bloat:** Stay on standard transports over
  `DIAL` until measured pain justifies more; keep relays uniform (no
  first-relay splice/tee, live wire path-mappings, or `N:M` push soup); skip
  browser direct WebTransport and meta-linter/audit ceremony.
