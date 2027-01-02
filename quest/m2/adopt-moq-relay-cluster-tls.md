# [S] Adopt moq-relay PeerConnection TLS identity and in-memory cluster TLS hooks

## Goal

Adopt `moq-relay`'s negotiated peer TLS leaf/chain metadata on `PeerConnection`
and in-memory `Builder::with_cluster_{identity,reload,client_auth}` hooks
([moq-dev/moq#15267](https://github.com/moq-dev/moq/issues/15267)), deleting
`crates/kixel/src/control/snapshot.rs`'s fragile `(connection.id, peer.reconnects)`
pin-history heuristic and eliminating filesystem `notify`-watcher reloads for
`leaf.pem` and `ca.pem` in `crates/kixel/src/control/identity.rs` and
`crates/kixel/src/control.rs`.

Non-goals: removing durable on-disk caching of `snapshot.json` and
`identity-<sha256>.json` for offline startup (disk state stays for offline
boot, but is no longer used as the live TLS reload channel).

## Plan

1. **Bump `moq-dev/moq` (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once
     [moq-dev/moq#15267](https://github.com/moq-dev/moq/issues/15267) lands.
2. **Delete the `Dials::apply` pin-history heuristic
   (`crates/kixel/src/control/snapshot.rs`):**
   - Delete `Pin` and `Registration::sessions` (`(connection.id, peer.reconnects)`
     pin tracking).
   - Inspect each live `PeerConnection`'s verified leaf SHA-256 fingerprint,
     verified certificate chain fingerprints, and leaf expiry (`expires` /
     `not_after`, matching `moq_auth::Tls::expires`) directly against
     `revoked_certs` and the active peer's allowed leaf hashes: kill a dialed
     connection iff its actual leaf or any CA in its verified chain is revoked,
     or its leaf is no longer listed while still unexpired (`expires > now`),
     while keeping a naturally expired leaf (`expires <= now`) alive as long as
     the peer retains a valid replacement certificate. This makes `#56`-class
     issuer-history bugs structurally unrepresentable without dropping healthy
     rotated sessions.
3. **Switch cluster TLS reloads to in-memory `Builder` hooks
   (`crates/kixel/src/control/identity.rs`, `crates/kixel/src/control.rs`):**
   - Wire `Builder::with_cluster_identity`, `Builder::with_cluster_reload`, and
     `Builder::with_cluster_client_auth` so CSR renewals and mesh CA rotations
     update cluster TLS credentials directly in memory and trigger
     deterministic reloads without waiting on filesystem `notify` watchers for
     `leaf.pem`/`ca.pem`.
   - Keep persisting cached `snapshot.json` and `identity-<sha256>.json` so
     offline restart continues booting cleanly from the last verified state.
4. **End-to-end real-node tests (`crates/kixel/src/control/test.rs`):**
   - Keep every rotation, CA retirement, retired-CA revocation, and `#56`
     relisted-leaf revocation test green, and add a multi-cert overlap test
     proving revoking leaf A closes only connections that actually
     authenticated with leaf A while preserving a concurrent connection that
     authenticated with leaf B (verifying the revocation test fails if the
     guard is removed).
   - Verify CSR renewal and CA rotation take effect immediately in memory and
     offline startup still boots from cached state.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check`.

## Hosts

- linux - runs `just ci` and `nix flake check` after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#15267](https://github.com/moq-dev/moq/issues/15267) exposes verified TLS leaf/chain fingerprints and leaf expiry (`expires` / `not_after`, matching `moq_auth::Tls`) on `moq_relay::nodes::PeerConnection` and adds `Builder::with_cluster_{identity,reload,client_auth}`. Check: `PeerConnection` carries verified TLS leaf/chain fingerprints plus leaf expiry and `moq_relay::Builder` exposes cluster identity/reload/client_auth hooks on `moq-dev/moq` `main`.

## Related

- [Fix control-plane reliability bugs, align pull telemetry, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - lands the `v0.1.0` `#56` authority-union patch and `now` skew fix in `Dials::apply` before this quest deletes the heuristic
- [Build native Rattle control transport, state store, and rind TLS/X.509/CSR seam](/quest/m3/native-control-transport-and-rind-tls.md) - Wave 2 in-memory `rind` TLS seam
