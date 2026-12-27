# [M] In-network MoQ cache, local fan-out, and static peering

## Goal

Implement the core `kixel` node binary wrapping `moq-relay` so a user can drop
`kixel` into a LAN, venue, VPC, or robot fleet with static config/CLI flags
(`--listen`, `--config`, `--upstream`, `--peer`, `--auth-key`,
`--peer-auth-key`) to cache and fan out remote MoQ broadcasts locally (one
upstream copy shared across N local subscribers, zero upstream traffic when
idle) and peer directly with other local `kixel` nodes authenticated by
standard `moq-auth` JWTs.

Non-goals: dynamic `kixel.ai` control-plane sync (owned by
[control-client.md](/quest/m1/control-client.md)); TCP or UDP `DIAL` proxying
(owned by [tcp-proxy.md](/quest/m1/tcp-proxy.md) and
[udp-proxy.md](/quest/m1/udp-proxy.md)); NixOS service packaging (owned by
[nixos-service.md](/quest/m1/nixos-service.md)); custom Ed25519 mTLS or offline
PKI; STUN/NAT hole punching; or Chord overlay routing.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Static CLI/config flags first to ship immediately.** ✅ Let users and tests
  run `kixel` with `--config` / `--upstream` / `--peer` / `--auth-key` /
  `--peer-auth-key` and secret files (`--token-file` / env vars; never raw
  tokens in CLI args) without waiting on the `kixel.ai` control-plane endpoint,
  which lands in parallel in [control-client.md](/quest/m1/control-client.md)
  (rejected: blocking v0.1 on control-plane readiness).
- **Verify standard `moq-auth` JWTs inside `kixel`'s in-process
  `moq_relay::auth::Admission`, with separate client and peer verification
  keys.** ✅ Upstream `moq_auth::Claims` carries `root`, `publish`, `subscribe`,
  `push`, `listen`, and `id` (`jti`) (and rejects unknown fields; it does not
  carry `link`, `dial`, or `accept`). Using a dedicated `--peer-auth-key`
  separate from client `--auth-key` ensures a removed or replayed peer token
  can never fall back to normal client access: peer tokens verify only against
  `--peer-auth-key` and must match an active configured peer `jti` (`Claims::id`)
  to receive `link: Some(Link::Peer)` plus configured `dial`/`accept` scopes
  (rejected: sharing one verification key between peers and clients; adding
  custom claims to `moq-auth` JWTs; shared symmetric HS256 secret; custom mTLS
  hooks).

Implementation guidance:

1. **Thin node wrapper over `moq-relay`:**
   - Embed `moq_relay::Cluster` / relay runtime directly. In upstream
     `moq-relay`, `kixel.enabled` is **node-wide** (not per-link):
     - Default `kixel.enabled = false` on broadcast-only cache nodes so they
       speak standard `moq-lite` and work against any `kixel.ai` relay version.
     - Enable `kixel.enabled = true` (exposing `Cluster::tunnels()` for
       `tcp-proxy` / `udp-proxy`) only when tunnels/pushes are configured or
       explicitly opted in; note that `kixel-00-wip` requires matching wire
       revisions across linked nodes until upstream bumps `-wip` ALPNs on wire
       breaks to allow clean `moq-lite` fallback.
   - Configure QUIC listener (`--listen`), TLS cert/key, upstream links, and
     local peer links via `--config <file.toml>` and CLI flags. Keep all bearer
     tokens in files (`token_file` / `--token-file` or env vars) — never
     provide a raw `--token <jwt>` CLI flag that leaks into process listings
     (`ps`).
2. **Safe upstream and peer link scoping (`moq_relay::cluster::Peer`):**
   - **Upstream links (`[[upstream]]` / `--upstream`):** ALWAYS set
     `Peer::with_upstream(true)` so a node with two upstreams never transits
     traffic between `kixel.ai` relays. Set `Peer::with_cost(...)` higher than
     local peer links, and set `Peer::with_root(...)` to the configured `root`
     (or derive it from the entry's token `Claims::root`) so tenant-scoped
     paths align on both sides.
   - **Local peer links (`[[peer]]` / `--peer`):** Set lower route cost,
     explicit `root` (or derived from token), per-peer `token_file` via
     `Peer::with_token`, and TLS certificate verification via a configured
     private CA (`[connect] tls.root` with `system_roots = true` so public
     upstreams keep system roots; never insecure TLS or plaintext `http://`
     bootstrap). Per-peer pinned fingerprints arrive in
     [control-client.md](/quest/m1/control-client.md).
   - **Outbound `dial`/`accept` scoping (when `kixel.enabled == true`):**
     Whenever `kixel.enabled` is on, explicitly call `Peer::with_dial` and
     `Peer::with_accept` on every outbound upstream and peer entry, defaulting
     to **empty = none** (overriding `moq-relay`'s unscoped default). When
     `kixel.enabled == false`, omit `with_dial`/`with_accept` because
     `Cluster::connect` rejects them while `kixel` is off.
3. **In-process `moq_relay::auth::Admission` (`--auth-key` and `--peer-auth-key`):**
   - **Client tokens (`--auth-key`):** verify with `moq_auth::Key::verify` and
     grant only the verified `Claims`'s `root`, `publish`, `subscribe`, `push`,
     and `listen` prefixes (`link: None`, `dial`/`accept` empty), whether or
     not the client token carries a `jti`.
   - **Peer tokens (`--peer-auth-key`, distinct key from `--auth-key`):**
     verify with `moq_auth::Key::verify` and require `Claims::id` (`jti`) to
     match an active configured inbound peer entry's `inbound_jtis`; if it does
     not match, **refuse loudly** (never fall back to client access). Matched
     peers receive `link: Some(Link::Peer)` plus their explicitly configured
     `root`, `dial`, and `accept` prefixes (omitting `dial`/`accept` when
     `kixel.enabled == false`).
4. **End-to-end verification of the core invariants:**
   - **Single upstream copy with non-empty project `root`:** start an upstream
     `moq-relay`, a `kixel` cache node with an upstream token rooted at
     `tenant-a`, 1 publisher on upstream at `tenant-a/cam`, and 3 local
     subscribers with `tenant-a` JWTs; assert all 3 receive `cam` while
     upstream sees exactly 1 subscription/copy.
   - **Zero subscribers = zero cost:** drop all 3 subscribers and verify the
     upstream subscription closes cleanly.
   - **No upstream-to-upstream transit:** connect one `kixel` node to two
     upstream relays (`upstream = true` on both) and assert a broadcast
     published on upstream A is never offered or transited to upstream B.
   - **Direct local peering with private CA TLS:** connect two `kixel` nodes
     directly using `--peer-auth-key` JWTs (`jti`-matched peer admission) and a
     configured private CA (`tls.root` + `system_roots = true`), and verify
     broadcasts flow directly across the local link instead of hair-pinning
     through the higher-cost upstream.
   - **Auth enforcement:** verify invalid, expired, and wrong-prefix client
     JWTs are refused loudly, that an ordinary client JWT carrying its own
     `jti` is still admitted as a client, and that a peer JWT (`--peer-auth-key`)
     whose `jti` is missing or unrecognized is refused loudly and never falls
     back to client access.

Tests: Rust integration tests covering all five invariants above, plus
`just check`.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the workspace and `moq-relay` (`_kixel`) dependency

## Related

- [Add NixOS services.kixel module and VM boot check](/quest/m1/nixos-service.md) - packages this daemon as an unprivileged NixOS service
- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - builds on the node's `moq-relay` `Tunnels`
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - replaces static config entries with live control-panel updates and per-peer TLS fingerprints
