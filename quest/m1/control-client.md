# [M] Connect kixel nodes to the kixel.ai control panel

## Goal

Connect a `kixel` node to `kixel.ai` as its control panel (`--control <url>` +
`--control-token-file` / `KIXEL_CONTROL_TOKEN`) so `kixel.ai` tells each node
which upstream relays and local peers to connect to and hands out its mesh
verification key, per-link scoped `moq-auth` tokens, peer TLS fingerprints,
and inbound peer `jti` allowlist—while keeping static `--upstream`/`--peer`
mode working for local dev and persisting the last valid snapshot to disk so
already-joined LAN peers keep running across brief WAN outages.

Non-goals: building a standalone control-plane server in `kixel`; offline PKI,
delegated signers, or key-custody chains; STUN/reflexive NAT candidate
discovery; or enterprise OIDC/X.509 attestation.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **`kixel.ai` is the sole control panel; `kixel` stays a thin data plane.** ✅
  Consistent with [VISION.md](/VISION.md), `kixel` ships zero server/database
  control plane of its own: it consumes upstream URLs, local peer entries, the
  mesh public verification key(s), and scoped `moq-auth` JWTs from `kixel.ai`,
  and keeps a minimal disk cache (`0600`) of the last valid snapshot for brief
  WAN blips (rejected: shipping a standalone SQLite coordinator in `kixel`;
  strictly stateless boot that breaks on any WAN hiccup).

Implementation guidance:

1. **Control-plane client and snapshot schema:**
   - Authenticate to `kixel.ai` with a dedicated control credential flag and
     env var (`--control-token-file` / `KIXEL_CONTROL_TOKEN`, never reusing
     static mode's `--token-file` and never accepting raw tokens in CLI args).
   - Receive live snapshot updates carrying:
     - `auth_keys`: mesh/project `moq-auth` public verification key(s) for
       verifying incoming local client and peer JWTs via `moq_auth::Key::verify`.
     - `upstreams`: ordered list of `kixel.ai` relay entries, each with
       `{ url, token, root, dial, accept, kixel }`:
       - Always configured with `Peer::with_upstream(true)` (preventing
         upstream-to-upstream transit), explicit `root`, explicit
         `dial`/`accept` (defaulting to empty = none), and its own narrowly
         scoped `moq-auth` `token` (`Peer::with_token`).
       - `kixel` flag gates `[kixel]` (`kixel-00-wip`) on the upstream link so
         broadcast-only nodes stay on standard `moq-lite` unless `kixel.ai`
         advertises a compatible `[kixel]` wire revision.
     - `peers`: local/private peer entries (no STUN), each with
       `{ id, url, fingerprint, token, inbound_jti, root, dial, accept }`:
       - **Per-peer outbound token (`token` via `Peer::with_token`):** never
         reuse the node's upstream JWT on peer links, so a compromised LAN peer
         cannot replay the token against `kixel.ai` or other nodes.
       - **Pinned TLS certificate fingerprint (`fingerprint` via
         `Peer::with_fingerprint`, [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640)):**
         verifies private-IP LAN peers without insecure TLS or plaintext
         `http://` bootstrap.
       - **Inbound peer identity & policy (`inbound_jti`, `root`, `dial`,
         `accept`):** `kixel`'s in-process `moq_relay::auth::Admission` matches
         verified `Claims::id` (`jti`) against active `peers[*].inbound_jti` to
         grant `link: Some(Link::Peer)` and directional `dial`/`accept` scopes.
     - `revoked_jtis` (optional alongside removing `inbound_jti`): explicitly
       blocks revoked client or peer token IDs immediately even before JWT
       expiry.
2. **Live reconciliation, bidirectional revocation, and disk cache:**
   - Diff incoming upstream and peer lists cleanly: dial added peers, close
     removed outbound links immediately, and on peer removal drop its
     `inbound_jti`, close every active inbound `auth::Lease` holding that `jti`,
     and reject reconnects presenting that unexpired JWT.
   - Apply refreshed per-link JWTs in place without dropping active broadcasts
     or TCP/UDP tunnels.
   - Persist the last verified control snapshot atomically (`0600`) in the
     node's state directory so a LAN mesh survives brief `kixel.ai` outages
     within JWT/key validity, while static `--upstream`/`--peer` mode remains
     available for local dev and tests.
3. **Contract tests with an in-process mock control server:**
   - Test initial bootstrap, live peer addition/removal, non-empty project
     `root`, two-upstream no-transit invariant, per-peer token isolation (peer
     B's token cannot authenticate to upstream or peer C), in-band JWT renewal
     without dropping active broadcasts or TCP tunnels, revocation on **both**
     the dialing and accepting sides (inbound peer session closes immediately
     and reconnect with the same unexpired JWT is refused), and startup /
     continuity from the cached snapshot while the mock control server is down.

Tests: Rust integration tests against an in-process mock control server
covering all cases above, plus `just check`.

## Waiting

- kixel.ai: publish and deploy the node control endpoint (node token -> `auth_keys`, per-upstream scoped `{ url, token, root, dial, accept, kixel }`, and per-peer `{ id, url, fingerprint, token, inbound_jti, root, dial, accept }`), and enable `[kixel]` on `kixel.ai` relays at a coordinated wire revision for WAN tunnels. Check: endpoint schema is finalized and reachable on staging `kixel.ai`.
- moq-dev/moq: [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640) lands `Peer::with_fingerprint` on `moq_relay::cluster::Peer` so private-IP peer links verify TLS certificates safely. Check: `Peer::with_fingerprint` exists on `moq-dev/moq` `main`.

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node, in-process `Admission`, and scoped `Peer` links
