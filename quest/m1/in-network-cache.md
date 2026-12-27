# [M] In-network MoQ cache, local fan-out, and static peering

## Goal

Implement the core `kixel` node binary wrapping `moq-relay` so a user can drop
`kixel` into a LAN, venue, VPC, or robot fleet with static config/CLI flags
(`--listen`, `--config`, `--upstream`, `--peer`, `--auth-key`) to cache and fan
out remote MoQ broadcasts locally (one upstream copy shared across N local
subscribers, zero upstream traffic when idle) and peer directly with other
local `kixel` nodes authenticated by standard `moq-auth` JWTs.

Non-goals: dynamic `kixel.ai` control-plane sync (owned by
[control-client.md](/quest/m1/control-client.md)); TCP or UDP `DIAL` proxying
(owned by [tcp-proxy.md](/quest/m1/tcp-proxy.md) and
[udp-proxy.md](/quest/m1/udp-proxy.md)); NixOS service packaging (owned by
[nixos-service.md](/quest/m1/nixos-service.md)); custom Ed25519 mTLS or offline
PKI; STUN/NAT hole punching; or Chord overlay routing.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Static CLI/config flags first to ship immediately.** ✅ Let users and tests
  run `kixel` with `--config` / `--upstream` / `--peer` / `--auth-key` and
  secret files (`--token-file` / env vars; never raw tokens in CLI args) without
  waiting on the `kixel.ai` control-plane endpoint, which lands in parallel in
  [control-client.md](/quest/m1/control-client.md) (rejected: blocking v0.1 on
  control-plane readiness).
- **Verify standard `moq-auth` JWTs inside `kixel`'s in-process
  `moq_relay::auth::Admission`.** ✅ Upstream `moq_auth::Claims` carries `root`,
  `publish`, `subscribe`, `push`, `listen`, and `id` (`jti`) (and rejects
  unknown fields; it does not carry `link`, `dial`, or `accept`). `kixel`
  verifies incoming JWTs with `moq_auth::Key::verify` against `--auth-key`,
  maps normal clients straight to their `Claims` grant, and grants
  `link: Some(Link::Peer)` plus configured `dial`/`accept` scopes strictly to
  configured peer token IDs (`Claims::id` / `jti`) (rejected: adding custom
  claims to `moq-auth` JWTs; shared symmetric HS256 secret; custom mTLS hooks).

Implementation guidance:

1. **Thin node wrapper over `moq-relay`:**
   - Embed `moq_relay::Cluster` / relay runtime directly. Support enabling
     `kixel.enabled = true` (exposing `Cluster::tunnels()` for `tcp-proxy` /
     `udp-proxy`), while keeping `kixel-00-wip` version skew safe:
     - When only caching MoQ broadcasts with no tunnels/pushes configured on an
       upstream link, speak standard `moq-lite` so a `kixel` binary never breaks
       against a `kixel.ai` relay running a different `moq` build.
     - Document the wire-skew contract for `[kixel]` links (`kixel-00-wip`
       requires matching wire revisions; incompatible `-wip` revisions should
       bump their ALPN so mismatched peers fall back to `moq-lite`).
   - Configure QUIC listener (`--listen`), TLS cert/key (or self-signed local
     TLS for dev), upstream links, and local peer links via `--config <file.toml>`
     and CLI flags. Keep all bearer tokens in files (`token_file` / `--token-file`
     or env vars) — never provide a raw `--token <jwt>` CLI flag that leaks
     into process listings (`ps`).
2. **Safe upstream and peer link scoping (`moq_relay::cluster::Peer`):**
   - **Upstream links (`[[upstream]]` / `--upstream`):** ALWAYS set
     `Peer::with_upstream(true)` so a node with two upstreams never transits
     traffic between `kixel.ai` relays. Set `Peer::with_cost(...)` higher than
     local peer links, set `Peer::with_root(...)` to the configured `root` (or
     derive it from the entry's token `Claims::root`) so tenant-scoped paths
     align on both sides, and explicitly set `Peer::with_dial` and
     `Peer::with_accept` (defaulting to **empty = none**, overriding
     `moq-relay`'s unscoped default!).
   - **Local peer links (`[[peer]]` / `--peer`):** Set lower route cost,
     explicit `root` (or derived from token), explicit `dial`/`accept` scopes
     (defaulting to **empty = none**), per-peer `token_file` via
     `Peer::with_token`, and TLS certificate verification via a pinned SHA-256
     certificate fingerprint (`Peer::with_fingerprint` from
     [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640), never
     insecure TLS or plaintext `http://` fingerprint bootstrap).
3. **In-process `moq_relay::auth::Admission` (`--auth-key`):**
   - Verify incoming client and peer JWTs via `moq_auth::Key::verify` against
     the configured mesh/project public key(s) (`--auth-key`).
   - Normal local clients receive only the `root`, `publish`, `subscribe`,
     `push`, and `listen` rights from their verified `Claims` (`link: None`,
     `dial`/`accept` empty).
   - Configured inbound peers (matched by verified `Claims::id` / `jti`)
     receive `link: Some(Link::Peer)` plus their explicitly configured `root`,
     `dial`, and `accept` prefixes.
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
   - **Direct local peering with pinned TLS fingerprint:** connect two `kixel`
     nodes directly using `moq-auth` JWTs (`jti`-matched peer admission) and
     pinned TLS fingerprints, and verify broadcasts flow directly across the
     local link instead of hair-pinning through the higher-cost upstream.
   - **Auth enforcement:** verify invalid, expired, wrong-prefix, and
     unrecognized-`jti` JWTs are refused loudly.

Tests: Rust integration tests covering all five invariants above, plus
`just check`.

## Waiting

- moq-dev/moq: [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640) lands `Peer::with_fingerprint` on `moq_relay::cluster::Peer` so private-IP static `--peer` links verify TLS certificates safely without insecure mode. Check: `Peer::with_fingerprint` exists on `moq-dev/moq` `main`.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the workspace and `moq-relay` (`_kixel`) dependency

## Related

- [Add NixOS services.kixel module and VM boot check](/quest/m1/nixos-service.md) - packages this daemon as an unprivileged NixOS service
- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - builds on the node's `moq-relay` `Tunnels`
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - replaces static config entries with live control-panel updates
