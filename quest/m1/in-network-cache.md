# [M] In-network MoQ cache, local fan-out, and static peering

## Goal

Implement the core `kixel` node binary wrapping `moq-relay` (with `--kixel`
enabled) so a user can drop `kixel` into a LAN, venue, VPC, or robot fleet with
static CLI/config flags (`--listen`, `--upstream`, `--peer`, `--token`,
`--auth-key`) to cache and fan out remote MoQ broadcasts locally (one upstream
copy shared across N local subscribers, zero upstream traffic when idle) and
peer directly with other local `kixel` nodes authenticated by standard
`moq-auth` JWTs.

Non-goals: dynamic `kixel.ai` control-plane sync (owned by
[control-client.md](/quest/m1/control-client.md)); TCP or UDP `DIAL` proxying
(owned by [tcp-proxy.md](/quest/m1/tcp-proxy.md) and
[udp-proxy.md](/quest/m1/udp-proxy.md)); custom Ed25519 mTLS or offline PKI;
STUN/NAT hole punching; or Chord overlay routing.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Static CLI/config flags first to ship immediately.** ✅ Let users and tests
  run `kixel` with `--upstream`, `--peer`, `--token` (or `--token-file`), and
  `--auth-key` (or TOML config) without waiting on the `kixel.ai` control-plane
  endpoint, which lands in parallel in
  [control-client.md](/quest/m1/control-client.md) (rejected: blocking v0.1 on
  control-plane readiness).
- **Authenticate peers and local clients with standard `moq-auth` JWTs.** ✅
  Verify JWTs against the mesh/project public key in stock `moq-relay` with
  zero upstream `moq-dev/moq` changes (rejected: shared symmetric HS256 secret
  letting any node sign for the mesh; custom mTLS hooks).

Implementation guidance:

1. **Thin node wrapper over `moq-relay` (`--kixel` enabled):**
   - Embed `moq_relay::Cluster` / relay runtime directly with `kixel.enabled = true`,
     exposing `Cluster::tunnels()` for the `tcp-proxy` and `udp-proxy` quests.
   - Configure QUIC listener (`--listen`), TLS cert/key (or self-signed local
     TLS for dev), upstream relay link(s) (`--upstream <url>` at higher route
     cost so local peer links are preferred over WAN), and direct local peer
     link(s) (`--peer <url>` at lower route cost).
   - Accept `--config <file.toml>` beside CLI flags; keep secrets in files
     (`--token-file`) or env vars so secrets never leak into process listings
     or systemd units.
2. **`moq-auth` JWT verification and local dev helper:**
   - Verify incoming local client and peer JWTs via `moq-auth` against
     `--auth-key` (public key / JWKS), honoring `root`, `publish`, `subscribe`,
     `dial`, `accept`, and `link` grants natively.
   - Provide a small `kixel token` (or `moq-auth` helper docs) only if needed
     for generating local test/static JWTs without inventing a second token
     format.
3. **End-to-end verification of the core invariants:**
   - **Single upstream copy (venue cache guarantee):** start an upstream
     `moq-relay`, a `kixel` cache node, 1 publisher on upstream, and 3 local
     subscribers on `kixel`; assert all 3 receive the broadcast while upstream
     sees exactly 1 subscription/copy.
   - **Zero subscribers = zero cost:** drop all 3 subscribers and verify the
     upstream subscription closes cleanly.
   - **Direct local peering:** connect two `kixel` nodes directly with
     `moq-auth` JWTs (`link` grant) and verify broadcasts flow directly across
     the local link instead of hair-pinning through the higher-cost upstream.
   - **Auth enforcement:** verify invalid, expired, or wrong-prefix JWTs are
     refused loudly.

Tests: Rust integration tests covering all four invariants above, plus
`just check`.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the workspace and `moq-relay` dependency

## Related

- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - builds on the node's `moq-relay` `Tunnels`
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - replaces static `--upstream`/`--peer`/`--token` flags with live control-panel updates
