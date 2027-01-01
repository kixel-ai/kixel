# [M] Connect kixel nodes to the kixel.ai control panel

## Goal

Connect a `kixel` node to `kixel.ai` as its control panel (`--control <url>` +
`--control-token-file` / `KIXEL_CONTROL_TOKEN`) so the node obtains a
short-lived mesh-CA leaf certificate via local keygen + CSR (keeping its
private key local), receives live upstream relays, local peer lists (with
pinned allowed leaf hashes and expiries), client `auth_keys`, and certificate
revocations (`revoked_certs`), enforces revocations immediately on **both**
inbound and outbound peer links, renews certificates with zero tunnel
downtime, and persists the last valid snapshot (including `revoked_certs`) to
disk so already-joined LAN peers keep running across brief WAN outages.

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
  `revoked_certs` revocation on both sides.** ✅ Each node generates its own
  private key locally (never leaving the machine) and sends a CSR carrying its
  local private IP SANs to `kixel.ai` to obtain and renew a short-lived leaf
  cert under the mesh CA. `kixel.ai` revokes compromised nodes or certs
  immediately via `revoked_certs` (SHA-256 chain hashes) and by updating
  `peers[*].cert_hashes` — enforced inbound by `Admission` and outbound via
  pinned allowed leaf hashes on `cluster::Peer`
  ([moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640)) (rejected:
  `kixel.ai` generating and shipping node private keys in the snapshot;
  per-peer JWTs).

Decided 2026-12-31 with the maintainer (`/quest-plan`, read-only bug hunt):

- **Wire outbound `Peer::with_fingerprints` for static `--peer URL,cert=HASH`
  and `[[peer]] cert_hashes` peers as well once
  [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640) lands.** ✅
  Closes the gap where static mode only enforces `cert_hashes` on inbound mTLS
  admission while leaving outbound peer dials unpinned under `mesh_ca`
  (rejected: leaving static `--peer` outbound unpinned until `--control`
  replaces it).

Decided 2027-01-01 (maintainer, `/quest-run`):

- **Start now against the published control API, without waiting for a live
  staging endpoint or WAN tunnels.** ✅
  [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640) landed
  `Peer::with_fingerprints`, the `kixel.ai` control schema is final, and the
  contract tests use an in-process mock server, so nothing here needs the live
  service; the live check gates
  [release-v0-1-0.md](/quest/m1/release-v0-1-0.md) instead (rejected: waiting
  for staging; also waiting for `[kixel]` on `kixel.ai` relays).
- `kixel.ai` sends `kixel: false` until it enables WAN tunnels. Still implement
  and test the live `kixel` toggle against the mock server.

The pinned `moq-dev/moq` revision predates `Peer::with_fingerprints`: start by
updating `Cargo.lock` to a `main` at or past
[moq-dev/moq#15089](https://github.com/moq-dev/moq/pull/15089).

Published API contract (bearer control token). `--control` takes the node's full
`controlUrl` as `kixel.ai` shows it, ending in
`/v1/projects/{pid}/sites/{sid}/nodes/{nid}`, so no flag carries an ID:

- `POST /csr` takes camelCase `{ csrPem, listenPort, advertisedIp }` and returns
  `{ certPem, meshCaPem, fingerprint, expiresAt }` (`expiresAt` is RFC 3339).
- `GET /stream` is Server-Sent Events: each `snapshot` event's data is one
  complete snake_case snapshot, sent on connect and on every change, with a
  comment every 25s as a keepalive.
- Upstream and peer entries omit `push` and `listen` for now: treat a missing
  one as empty (none). `cert_hashes[].expires` is in Unix seconds.
- While `kixel` is `false`, upstream `dial` and `accept` are empty, but a peer's
  may not be. Apply none of them and log a warning instead of refusing the
  snapshot, which would also lose its revocations. Refuse to start when local
  `--expose` or `--dial` mappings meet `kixel: false`, naming the cause; on a
  live change to `false`, close those proxies and warn.
- Upstream JWTs last 15 minutes, arrive refreshed in later snapshots, and always
  grant `publish` on `.kixel/node/<id>`.
- `kixel.ai` refuses a CSR for an IP another live node in the site advertises.

Implementation guidance:

1. **Bootstrap, CSR enrollment, and cert renewal:**
   - Authenticate to `kixel.ai` with a dedicated control credential flag and
     env var (`--control-token-file` / `KIXEL_CONTROL_TOKEN`, never reusing
     static mode's `--token-file` and never accepting raw tokens in CLI args).
   - Generate (or load from the `0600` state directory) a local TLS private
     key, submit a CSR containing only this node's local private/advertised IP
     SANs (no DNS SANs), receive the signed short-lived leaf cert +
     `mesh_ca.pem`, and automatically submit a fresh CSR before expiry,
     reloading `[cluster.listen]` and `[connect.tls]` via `moq-relay`'s TLS
     reload mechanism for new handshakes.
2. **Control snapshot schema:**
   - Receive live snapshot updates carrying:
     - `id`: this node's stable control-panel identifier (used to publish
       node-scoped broadcasts such as `.kixel/node/<id>`).
     - `mesh_ca`: mesh CA certificate (PEM) for `[cluster.listen]` `root` and
       `[connect.tls]` `root` (with `system_roots = true`).
     - `auth_keys`: project `moq-auth` public verification key(s) for verifying
       normal local client JWTs on `[listen]`.
     - `kixel`: node-wide boolean (matching `moq-relay`'s node-wide
       `kixel.enabled` switch) set true only when `kixel.ai` and the node run a
       compatible `kixel-00-wip` wire revision and tunnels/pushes are enabled.
     - `upstreams`: ordered list of `kixel.ai` relay entries, each with
       `{ url, token, root, dial, accept, push, listen }`:
       - Always configured with `Peer::with_upstream(true)` (preventing
         upstream-to-upstream transit), explicit `root`, and its own narrowly
         scoped `moq-auth` `token` (`Peer::with_token`). When `kixel == true`,
         explicitly pass `Peer::with_dial`, `Peer::with_accept`,
         `Peer::with_push`, and `Peer::with_listen` (defaulting to empty =
         none); when `kixel == false`, omit all four. A node rejects
         contradictory non-empty `dial`, `accept`, `push`, or `listen` scopes
         instead of silently changing transport mode or dropping scopes, so
         `Cluster::connect` stays on standard `moq-lite`.
     - `peers`: local/private peer entries (no STUN), each with
       `{ id, url, cert_hashes: [{ hash, expires }], root, dial, accept, push, listen }`:
       - Authenticated mutually via `[cluster.listen]` / `[connect.tls]` mTLS
         under `mesh_ca` (no per-peer JWTs).
       - **Outbound leaf pinning (`Peer::with_fingerprints`,
         [moq-dev/moq#14640](https://github.com/moq-dev/moq/issues/14640)):**
         pin every dialed peer to `peers[*].cert_hashes` minus `revoked_certs`,
         separating natural expiry from explicit revocation:
         - A changed fingerprint set updates the running dial **in place
           without redialing** while the server's presented leaf remains in the
           pin set, and **closes the live link immediately** when the peer is
           removed or the presented leaf is revoked.
         - When a previously pinned `old` leaf naturally expires and is dropped
           from the snapshot's `cert_hashes` (while a renewed leaf is listed
           for the same peer `id` and `old` is **not** in `revoked_certs`), the
           node keeps `old` in that peer's pin set for the lifetime of the
           existing connection so live tunnels stay up; standard TLS CA
           validation still rejects the expired `old` leaf on any new
           handshake. If `old` is ever added to `revoked_certs` (or the peer is
           removed), `old` is immediately dropped from the pin set and the live
           link closes at once.
       - **Inbound matching and zero-downtime renewal:** `kixel`'s in-process
         `Admission` matches `moq-relay`'s verified `tls.chain[0]` against
         active `peers[*].cert_hashes` (after rejecting any chain hash in
         `revoked_certs`) and tracks each active inbound session's
         `lease::Producer` in a per-session map carrying peer `id` and verified
         `tls.chain`, so overlapping reconnects never drop a live session. When
         a new snapshot adds a renewed
         `{ hash, expires }` entry for that peer `id`, `Admission` calls
         `lease.update(...)` on **every** active session lease matching that
         peer `id` to advance the grant deadline to the renewed leaf's
         `expires` rather than dropping the link at the handshake's old
         `tls.expires` — keeping live broadcasts and long-lived TCP tunnels
         open across certificate renewals.
     - `revoked_certs`: explicit list of revoked SHA-256 certificate hashes
       (leaf, intermediate, or CA). Any verified `tls.chain` containing a hash
       in `revoked_certs` is **refused loudly** inbound even if still listed in
       `peers[*].cert_hashes`. When revoking an intermediate CA hash,
       `kixel.ai` also drops affected leaves from `peers[*].cert_hashes` so
       outbound leaf pinning immediately excludes them too.
3. **Live reconciliation, immediate cert revocation, and disk cache:**
   - Diff incoming upstream and peer lists cleanly: dial added peers, close
     removed outbound links immediately, and apply refreshed upstream JWTs in
     place without dropping active broadcasts or TCP/UDP tunnels.
   - **Immediate certificate revocation (both directions):**
     - **Inbound:** when a peer is removed from `peers` or any hash in its
       chain is added to `revoked_certs`, immediately terminate every active
       inbound `auth::Lease` whose verified `tls.chain` matches the removed or
       revoked hash, and refuse reconnects presenting that unexpired cert.
     - **Outbound:** recompute each peer's pinned fingerprints
       (`cert_hashes \ revoked_certs`, retaining an expired unrevoked `old`
       leaf hash while a renewed hash exists for the same peer `id` so only
       new handshakes reject the expired leaf via TLS CA validation) and apply
       them in place on the running dial (`Peer::with_fingerprints`): live
       links stay up across renewal and `old`'s natural expiry, and close
       immediately if the peer is removed, has no unrevoked hashes left, or
       its presented server leaf is explicitly revoked (`revoked_certs`).
   - **Live `kixel` toggle:** because `moq-relay` fixes `Cluster`'s
     `Option<Tunnels>` at construction time, a live change to the node-wide
     `kixel` boolean rebuilds the embedded relay/cluster (or restarts the node)
     cleanly rather than mutating peers in place.
   - **Offline continuity without forgetting revocations:** persist the last
     verified control snapshot — including `mesh_ca`, `peers`, and
     `revoked_certs` — atomically (`0600`) in the node's state directory so a
     LAN mesh survives brief `kixel.ai` outages within cert validity while
     preserving all known revocations across restarts. Static
     `--upstream`/`--peer` mode remains available for local dev and tests, and
     also pins outbound `[[peer]]` / `--peer URL,cert=HASH` entries with
     `Peer::with_fingerprints` (excluding `revoked_certs`) whenever
     `cert_hashes` are configured.
4. **Contract tests with an in-process mock control server:**
   - Test CSR enrollment (asserting the private key never leaves the node and
     the signed leaf carries only private IP SANs), live peer addition/removal,
     non-empty project `root`, two-upstream no-transit invariant, **zero-downtime
     cert renewal** (holding a live TCP tunnel open across both an inbound
     link past the old leaf's `expires` via `lease.update` and an outbound link
     while the dialed peer's renewed hash is added `[old]` → `[old, new]` AND
     past `old`'s natural expiry and removal from the snapshot, while verifying
     a fresh dial to a server presenting the expired `old` leaf is rejected by
     TLS), live `kixel` toggle rebuilding the cluster cleanly, **immediate cert
     revocation on both dialing and accepting sides** (inbound: revoking a leaf
     hash AND an intermediate hash closes live inbound sessions at once and
     blocks reconnects with the unexpired cert, even after a restart while the
     mock control server is down; outbound: revoking the presented leaf of a
     live outbound link via `revoked_certs` while another hash for that peer
     stays allowed closes the live link immediately, and dialing a server at a
     peer's IP that presents a revoked or unlisted leaf under the same CA and
     IP SAN is refused), static `--peer URL,cert=HASH` outbound leaf pinning
     refusing an unlisted/revoked server leaf under the same CA, and continuity
     from the cached snapshot during a mock control server outage.

Tests: Rust integration tests against an in-process mock control server
covering all cases above, plus `just check`.
