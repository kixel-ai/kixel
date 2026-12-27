# [M] Connect kixel nodes to the kixel.ai control panel

## Goal

Connect a `kixel` node to `kixel.ai` as its control panel (`--control <url>` +
node token file/env) so `kixel.ai` tells each node which upstream relays and
local peers to connect to and hands out its mesh verification key and
short-lived `moq-auth` JWTs—while keeping static `--upstream`/`--peer` mode
working for local dev and persisting the last valid snapshot to disk so
already-joined LAN peers keep running across brief WAN outages.

Non-goals: building a standalone control-plane server in `kixel`; offline PKI,
delegated signers, or key-custody chains; STUN/reflexive NAT candidate
discovery; or enterprise OIDC/X.509 attestation.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **`kixel.ai` is the sole control panel; `kixel` stays a thin data plane.** ✅
  Consistent with [VISION.md](/VISION.md), `kixel` ships zero server/database
  control plane of its own: it consumes peer lists, upstream URLs, the mesh
  public key, and short-lived `moq-auth` JWTs from `kixel.ai`, and keeps a
  minimal disk cache (`0600`) of the last valid snapshot for brief WAN blips
  (rejected: shipping a standalone SQLite coordinator in `kixel`; strictly
  stateless boot that breaks on any WAN hiccup).

Implementation guidance:

1. **Control-plane client:**
   - Authenticate to `kixel.ai` with a node token (`--token-file` / env var,
     never in CLI args) and subscribe/fetch live updates carrying:
     - `upstreams`: ordered list of `kixel.ai` relay URLs.
     - `peers`: local/private peer addresses to link directly (no STUN).
     - `auth_keys`: mesh/project `moq-auth` public verification key(s) for
       admitting local peers and clients.
     - `jwt`: this node's short-lived `moq-auth` JWT (refreshed before expiry
       and applied in-band on live links without dropping active streams).
2. **Live reconciliation without churn:**
   - Diff incoming peer/upstream lists cleanly: dial added peers, close removed
     peers immediately, and update active `moq-auth` leases in place on grant
     changes or key rotation.
   - Persist the last verified control snapshot atomically (`0600`) in the
     node's state directory so a LAN mesh survives brief `kixel.ai` outages
     within JWT/key validity, while static `--upstream`/`--peer` mode remains
     available for local dev and tests.
3. **Contract tests with an in-process mock control server:**
   - Test initial bootstrap, live peer addition/removal, in-band JWT renewal
     without dropping active broadcasts or TCP tunnels, revocation closing a
     peer session immediately, and startup/continuity from the cached snapshot
     while the mock control server is down.

Tests: Rust integration tests against an in-process mock control server
covering all cases above, plus `just check`.

## Waiting

- kixel.ai: publish and deploy the node control endpoint (node token -> upstream relay URLs, local peer list, mesh verify key, and short-lived `moq-auth` JWTs). Check: endpoint schema is finalized and reachable on staging `kixel.ai`.

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node, peer linking, and `moq-auth` JWT admission
