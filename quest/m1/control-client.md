# [M] Connect kixel nodes to the kixel.ai control panel

## Goal

Connect a `kixel` node to `kixel.ai` as its control panel (`--control <url>` +
`--control-token-file` / `KIXEL_CONTROL_TOKEN`) so the node obtains a
short-lived mesh-CA leaf certificate via local keygen + CSR (keeping its
private key local), receives live upstream relays, local peer lists, client
`auth_keys`, and certificate revocations (`revoked_certs`), enforces
revocations immediately on live peer sessions, and persists the last valid
snapshot (including `revoked_certs`) to disk so already-joined LAN peers keep
running across brief WAN outages.

Non-goals: building a standalone control-plane server in `kixel`; offline
delegated signers or custody chains; STUN/reflexive NAT candidate discovery; or
enterprise OIDC/X.509 attestation.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **`kixel.ai` is the sole control panel; `kixel` stays a thin data plane.** ✅
  Consistent with [VISION.md](/VISION.md), `kixel` ships zero server/database
  control plane of its own and keeps a minimal disk cache (`0600`) of the last
  valid snapshot (including `revoked_certs`) for brief WAN blips (rejected:
  shipping a standalone SQLite coordinator in `kixel`; strictly stateless boot
  that breaks on any WAN hiccup).
- **Local keygen + CSR for mesh-CA mTLS peer certificates, with explicit
  `revoked_certs` revocation.** ✅ Each node generates its own private key
  locally (never leaving the machine) and sends a CSR carrying its local LAN
  IP SANs to `kixel.ai` to obtain and renew a short-lived leaf cert under the
  mesh CA. `kixel.ai` revokes compromised nodes or certs immediately via
  `revoked_certs` (SHA-256 chain hashes) and by removing the peer from `peers`
  (rejected: `kixel.ai` generating and shipping node private keys in the
  snapshot; per-peer JWTs).

Implementation guidance:

1. **Bootstrap, CSR enrollment, and cert renewal:**
   - Authenticate to `kixel.ai` with a dedicated control credential flag and
     env var (`--control-token-file` / `KIXEL_CONTROL_TOKEN`, never reusing
     static mode's `--token-file` and never accepting raw tokens in CLI args).
   - Generate (or load from the `0600` state directory) a local TLS private
     key, submit a CSR containing this node's local interface/advertised IP
     SANs, receive the signed short-lived leaf cert + `mesh_ca.pem`, and
     automatically submit a fresh CSR before expiry, reloading `[cluster.listen]`
     and `[connect.tls]` via `moq-relay`'s TLS reload mechanism without
     dropping the node.
2. **Control snapshot schema:**
   - Receive live snapshot updates carrying:
     - `mesh_ca`: mesh CA certificate (PEM) for `[cluster.listen]` `root` and
       `[connect.tls]` `root` (with `system_roots = true`).
     - `auth_keys`: project `moq-auth` public verification key(s) for verifying
       normal local client JWTs on `[listen]`.
     - `kixel`: node-wide boolean (matching `moq-relay`'s node-wide
       `kixel.enabled` switch) set true only when `kixel.ai` and the node run a
       compatible `kixel-00-wip` wire revision and tunnels/pushes are enabled.
     - `upstreams`: ordered list of `kixel.ai` relay entries, each with
       `{ url, token, root, dial, accept }`:
       - Always configured with `Peer::with_upstream(true)` (preventing
         upstream-to-upstream transit), explicit `root`, and its own narrowly
         scoped `moq-auth` `token` (`Peer::with_token`). When `kixel == true`,
         explicitly pass `Peer::with_dial` and `Peer::with_accept` (defaulting
         to empty = none); when `kixel == false`, omit both so
         `Cluster::connect` stays on standard `moq-lite`.
     - `peers`: local/private peer entries (no STUN), each with
       `{ id, url, cert_hashes, root, dial, accept }`:
       - Authenticated mutually via `[cluster.listen]` / `[connect.tls]` mTLS
         under `mesh_ca` (no per-peer JWTs and no per-peer fingerprint pinning
         in `cluster::Peer`).
       - `cert_hashes` lists the peer's currently authorized leaf SHA-256
         hash(es) (overlapping old and new leaf during zero-downtime cert
         renewal), matched against `moq-relay`'s verified `tls.chain[0]` in
         `kixel`'s in-process `Admission` to grant `link: Some(Link::Peer)` and
         directional `dial`/`accept` scopes.
     - `revoked_certs`: explicit list of revoked SHA-256 certificate hashes
       (leaf, intermediate, or CA). Any verified `tls.chain` containing a hash
       in `revoked_certs` is **refused loudly** even if still listed in
       `peers[*].cert_hashes`.
     - `revoked_jtis` (optional): explicitly blocks revoked local client JWT
       IDs immediately before expiry.
3. **Live reconciliation, immediate cert revocation, and disk cache:**
   - Diff incoming upstream and peer lists cleanly: dial added peers, close
     removed outbound links immediately, and apply refreshed upstream JWTs in
     place without dropping active broadcasts or TCP/UDP tunnels.
   - **Immediate certificate revocation (both directions):** when a peer is
     removed from `peers` or any hash in its chain is added to `revoked_certs`,
     close any outbound link to that peer, immediately terminate every active
     inbound `auth::Lease` whose verified `tls.chain` matches the removed or
     revoked hash, and refuse reconnects presenting that unexpired certificate.
   - **Live `kixel` toggle:** because `moq-relay` fixes `Cluster`'s
     `Option<Tunnels>` at construction time, a live change to the node-wide
     `kixel` boolean rebuilds the embedded relay/cluster (or restarts the node)
     cleanly rather than mutating peers in place.
   - **Offline continuity without forgetting revocations:** persist the last
     verified control snapshot — including `mesh_ca`, `peers`, and
     `revoked_certs` — atomically (`0600`) in the node's state directory so a
     LAN mesh survives brief `kixel.ai` outages within cert validity while
     preserving all known revocations across restarts. Static
     `--upstream`/`--peer` mode remains available for local dev and tests.
4. **Contract tests with an in-process mock control server:**
   - Test CSR enrollment (asserting the private key never leaves the node and
     the signed leaf carries local IP SANs), live peer addition/removal,
     non-empty project `root`, two-upstream no-transit invariant, zero-downtime
     cert renewal with overlapping `cert_hashes`, live `kixel` toggle
     rebuilding the cluster cleanly, **immediate cert revocation on both
     dialing and accepting sides** (revoking a leaf hash AND an intermediate
     hash closes live inbound peer sessions at once and blocks reconnects with
     the unexpired cert, even after a restart while the mock control server is
     down), and continuity from the cached snapshot during a mock control
     server outage.

Tests: Rust integration tests against an in-process mock control server
covering all cases above, plus `just check`.

## Waiting

- kixel.ai: publish and deploy the node control endpoint (CSR signing under the mesh CA + live snapshot carrying `mesh_ca`, `auth_keys`, node-wide `kixel`, per-upstream `{ url, token, root, dial, accept }`, per-peer `{ id, url, cert_hashes, root, dial, accept }`, and `revoked_certs`), and enable `[kixel]` on `kixel.ai` relays at a coordinated wire revision for WAN tunnels. Check: endpoint schema is finalized and reachable on staging `kixel.ai`.

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the `kixel` node, `[cluster.listen]` mTLS, in-process `Admission`, and `revoked_certs` enforcement
