# [M] In-network MoQ cache, local fan-out, and static peering

## Goal

Implement the core `kixel` node binary wrapping `moq-relay` so a user can drop
`kixel` into a LAN, venue, VPC, or robot fleet with static config/CLI flags
(`--listen`, `--cluster-listen`, `--config`, `--upstream`, `--peer`,
`--auth-key`, `--mesh-ca`, `--peer-cert`, `--peer-key`) to cache and fan out
remote MoQ broadcasts locally (one upstream copy shared across N local
subscribers, zero upstream traffic when idle) and peer directly with other
local `kixel` nodes authenticated by mesh-CA mTLS certificates (with explicit
certificate revocation on inbound admission).

Non-goals: dynamic `kixel.ai` control-plane sync, CSR signing, and outbound
per-peer leaf pinning (owned by [control-client.md](/quest/m1/control-client.md));
TCP or UDP `DIAL` proxying (owned by [tcp-proxy.md](/quest/m1/tcp-proxy.md) and
[udp-proxy.md](/quest/m1/udp-proxy.md)); NixOS service packaging (owned by
[nixos-service.md](/quest/m1/nixos-service.md)); offline delegated signers or
custom PKI protocols; STUN/NAT hole punching; or Chord overlay routing.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Static CLI/config flags first to ship immediately.** ✅ Let users and tests
  run `kixel` with static `--config` / CLI flags and file/env secrets (never
  raw tokens in CLI args) without waiting on the `kixel.ai` control-plane
  endpoint, which lands in parallel in
  [control-client.md](/quest/m1/control-client.md) (rejected: blocking v0.1 on
  control-plane readiness).
- **Authenticate local peers with `moq-relay`'s native mesh-CA mTLS, and local
  clients / `kixel.ai` upstreams with standard `moq-auth` JWTs.** ✅ `moq-relay`
  already provides a dedicated mTLS-only `[cluster.listen]` port (`root =
  [mesh_ca]`), `[connect.tls]` (`cert`/`key`/`root` with `system_roots = true`
  and live reload), and verified `tls.chain` SHA-256 hashes + `tls.expires` in
  `moq_relay::auth::Admission`. Using mesh-CA mTLS for peers eliminates peer
  JWT bearer-token replay and client-fallback ambiguity on inbound links right
  away (while outbound per-peer leaf pinning for live revocation lands with
  `moq-dev/moq#14640` in [control-client.md](/quest/m1/control-client.md)),
  and keeps standard `moq-auth` JWTs (`--auth-key`) for local clients on
  `[listen]` and upstream links to `kixel.ai` (rejected: per-peer JWTs with a
  separate `--peer-auth-key` or reserved `jti` prefix; shared symmetric HS256
  secret; custom mTLS hooks).
- **Support explicit certificate revocation by SHA-256 chain hash.** ✅
  `Admission` checks `moq-relay`'s verified `tls.chain` against configured
  `revoked_certs` (leaf, intermediate, or CA SHA-256 hashes) as well as active
  peer `cert_hashes`, immediately terminating revoked inbound sessions and
  refusing reconnects even before `tls.expires`.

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
   - Configure two distinct QUIC listeners via `--config <file.toml>` and CLI
     flags:
     - **Client listener (`[listen]`, `--listen`):** serves local MoQ clients
       with no client-cert requirement (`listen.tls.root` unset), so browsers
       and local SDKs authenticate purely with `moq-auth` JWTs and are never
       prompted for client certificates.
     - **Peer mTLS listener (`[cluster.listen]`, `--cluster-listen`):**
       dedicated mTLS-only QUIC port with `root = [mesh_ca]` and this node's
       mesh-CA-signed `cert`/`key` (`--mesh-ca`, `--peer-cert`, `--peer-key`),
       admitting only peers presenting a valid certificate chained to `mesh_ca`.
   - Configure `[connect.tls]` with `cert` + `key` (this node's mesh leaf),
     `root = [mesh_ca]`, and `system_roots = true` so public `kixel.ai`
     upstreams verify against system roots while private-IP peers verify
     against `mesh_ca` via their IP SANs (never insecure TLS or plaintext
     `http://` bootstrap).
   - Keep all upstream bearer tokens in files (`token_file` / `--token-file` or
     env vars) — never provide a raw `--token <jwt>` CLI flag that leaks into
     process listings (`ps`).
2. **Safe upstream and peer link scoping (`moq_relay::cluster::Peer`):**
   - **Upstream links (`[[upstream]]` / `--upstream`):** ALWAYS set
     `Peer::with_upstream(true)` so a node with two upstreams never transits
     traffic between `kixel.ai` relays. Set `Peer::with_cost(...)` higher than
     local peer links, pass the upstream `moq-auth` JWT via `Peer::with_token`,
     and set `Peer::with_root(...)` to the configured `root` (or derive it from
     the token's `Claims::root`) so tenant-scoped paths align on both sides.
   - **Local peer links (`[[peer]]` / `--peer`):** Set lower route cost,
     explicit `root`, and authenticate via `[connect.tls]` mTLS (no peer JWT).
     Skip dialing any peer whose configured `cert_hashes` are all present in
     `revoked_certs`. (Outbound server-leaf pinning against a hijacked peer IP
     presenting a stolen revoked leaf under the same CA is added in
     [control-client.md](/quest/m1/control-client.md) once
     [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640) lands.)
   - **Outbound `dial`/`accept` scoping (when `kixel.enabled == true`):**
     Whenever `kixel.enabled` is on, explicitly call `Peer::with_dial` and
     `Peer::with_accept` on every outbound upstream and peer entry, defaulting
     to **empty = none** (overriding `moq-relay`'s unscoped default). When
     `kixel.enabled == false`, omit `with_dial`/`with_accept` because
     `Cluster::connect` rejects them while `kixel` is off.
3. **In-process `moq_relay::auth::Admission` (mTLS peers vs. JWT clients):**
   - **Peer sessions (`tls: Some(chain)` on `[cluster.listen]`):**
     - First check every SHA-256 hash in `tls.chain` against `revoked_certs`
       (leaf, intermediate, or CA); if any hash is revoked, **refuse loudly**
       even if the leaf appears in a peer entry.
     - Match the leaf hash (`tls.chain[0]`) against active configured peer
       entries' `cert_hashes`; if unrecognized, **refuse loudly** (never fall
       back to client JWT admission).
     - Grant matched peers `link: Some(Link::Peer)` plus their explicitly
       configured `root`, `publish`/`subscribe` (defaulting to full mesh
       beneath `root`), and `dial`/`accept` prefixes (omitting `dial`/`accept`
       when `kixel.enabled == false`). Store each active inbound
       `lease::Producer` keyed by peer `id` (with initial deadline `tls.expires`)
       so [control-client.md](/quest/m1/control-client.md) can advance the
       deadline in place on zero-downtime cert renewal or close it immediately
       on revocation/removal.
   - **Client sessions (`tls: None` on `[listen]`):**
     - Verify incoming JWTs with `moq_auth::Key::verify` against `--auth-key`
       and grant only the verified `Claims`'s `root`, `publish`, `subscribe`,
       `push`, and `listen` prefixes (`link: None`, `dial`/`accept` empty),
       whether or not the client JWT carries a `jti`.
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
   - **Direct local mTLS peering & inbound cert revocation:** connect two
     `kixel` nodes directly over `[cluster.listen]` + `[connect.tls]` using
     leaf certs signed by a test mesh CA (with loopback/private IP SANs) and
     verify broadcasts flow directly across the local link instead of
     hair-pinning through the higher-cost upstream; verify a cert signed by
     another CA, an unlisted leaf hash, or a leaf/intermediate hash in
     `revoked_certs` is refused loudly on inbound admission.
   - **Client auth isolation:** verify invalid, expired, and wrong-prefix
     client JWTs are refused loudly, an ordinary client JWT carrying a `jti` is
     admitted as a non-`link` client, and no client on `[listen]` can obtain
     `link` or tunnel rights.

Tests: Rust integration tests covering all five invariants above, plus
`just check`.

## Required

- [Set up Rust workspace, Cargo moq dependency, justfile, quest.toml, and CI](/quest/m0/workspace-and-ci.md) - provides the workspace and `moq-relay` (`_kixel`) dependency

## Related

- [Add NixOS services.kixel module and VM boot check](/quest/m1/nixos-service.md) - packages this daemon as an unprivileged NixOS service
- [Explicit 1:1 TCP proxying over kixel-net streams](/quest/m1/tcp-proxy.md) - builds on the node's `moq-relay` `Tunnels`
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - adds CSR cert issuance/renewal, outbound leaf pinning (`moq-dev/moq#14640`), live peer lists, and live `revoked_certs` enforcement from `kixel.ai`
