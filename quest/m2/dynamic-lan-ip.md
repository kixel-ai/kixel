# [M] Auto-detect private LAN IP and re-enroll on DHCP changes

## Goal

Allow `--control` nodes to bind `--cluster-listen` on an unspecified address
(`0.0.0.0:<port>` or `[::]:<port>`) by automatically detecting the host's
private LAN IP (RFC 1918, CGNAT `100.64.0.0/10`, or IPv6 ULA) for CSR
enrollment, and automatically re-enroll and rotate `leaf.pem` when the host's
private LAN IP changes (e.g. DHCP lease renewal or interface roam) without
requiring manual restarts or static-IP shell wrappers.

Non-goals: STUN, TURN, ICE, UDP hole punching, or peering over public/routable
IPs (explicit non-goals in [VISION.md](/VISION.md)); allowing ephemeral port `0`
on `--cluster-listen` in `--control` mode; or multi-IP active-active load
balancing across multiple LAN interfaces.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit):

- **Add a `[M]` `m2` quest for private LAN IP auto-detection and DHCP
  re-enrollment in `--control` mode.** ✅ Today `crates/kixel/src/control.rs`
  and `crates/kixel/src/control/identity.rs` resolve `--cluster-listen` once at
  startup, reject `0.0.0.0`/`[::]`, and never re-enroll if DHCP assigns a new
  private IP — creating high operational friction on LANs, venues, and robot
  fleets without violating [VISION.md](/VISION.md)'s no-NAT-traversal rule
  (rejected: deferring until DHCP churn is measured; requiring static-IP
  wrapper scripts).

Implementation guidance:

1. **Separate cluster bind address from advertised private IP
   (`crates/kixel/src/control.rs`, `crates/kixel/src/control/identity.rs`):**
   - Preserve exact existing behavior when `--cluster-listen` names a specific
     private IP (`10.0.0.8:4443`, `[fd00::1]:4443`): bind that IP, advertise
     that IP, and do not switch away from it.
   - When `--cluster-listen` uses an unspecified IP with a nonzero port
     (`0.0.0.0:<port>` or `[::]:<port>`), detect the host's active private LAN
     IP matching the socket's address family (e.g. via the OS routing table /
     non-sending UDP socket route probe toward the control server or private
     interface enumeration, filtering with `identity::private`).
   - Fail loud at startup if port is `0`, if only loopback/link-local/public
     IPs exist, or if multiple candidate private IPs exist with no unambiguous
     default route (instructing the operator to pass an explicit private IP on
     `--cluster-listen`).
2. **Detect private IP changes and re-enroll cleanly
   (`crates/kixel/src/control.rs`, `crates/kixel/src/control/identity.rs`):**
   - Monitor the active private LAN IP (via an injectable detector trait for
     deterministic tests) alongside certificate expiry and `mesh_ca` changes in
     the renewal loop.
   - While running, if IP detection temporarily returns no usable private IP or
     becomes ambiguous (the normal intermediate state during a DHCP renewal or
     Wi-Fi/interface roam), log a warning, keep the current verified identity
     and cached policy intact, and continue polling without exiting until one
     unambiguous private IP appears.
   - Because `cluster.listen` stays bound to `0.0.0.0:<port>` / `[::]:<port>`,
     an IP change does not require tearing down the public listener or local
     proxies: generate a fresh CSR with the new `advertised_ip` and same
     `listen_port`, submit `POST .../csr`, verify the signed leaf certificate
     matches the new IP SAN and active `mesh_ca`, and atomically swap
     `identity.json` and `leaf.pem` (reloading the cluster TLS identity).
   - Handle offline/transient control failures safely: retry re-enrollment with
     the existing backoff policy without erasing the last verified
     `snapshot.json` or revocations, and on offline restart with an unspecified
     bind, verify that the cached `identity.json` SAN still matches the current
     detected private IP (failing closed / waiting to re-enroll rather than
     serving a mismatched SAN).
3. **End-to-end verification and documentation
   (`crates/kixel/src/control/test.rs`, `README.md`):**
   - Test explicit static private IP (unchanged behavior), auto-detected
     private IP on `0.0.0.0:<port>`, refusal at startup when only loopback or
     public IPs are detected (verifying the test fails if the private-IP guard
     is removed), refusal of port `0`, transient empty/ambiguous IP detection
     during a live roam (node stays alive and re-enrolls once one private IP
     returns), and live IP-change re-enrollment where a peered `kixel` node
     transitions to the new advertised IP and certificate SAN without
     restarting.
   - Update `README.md` to document `0.0.0.0:<port>` / `[::]:<port>`,
     automatic DHCP re-enrollment, and when an explicit static private IP is
     still needed.

Tests: `just ci` (plus `nix build .#kixel --no-link` and native Linux
`nix flake check` if `Cargo.lock` or `flake.nix` changes).

## Related

- [Support headless mesh and proxy-only mode without a public client listener](/quest/m2/headless-proxy-mode.md) - combines with dynamic LAN IP detection for zero-boilerplate LAN and robot-fleet deploys
