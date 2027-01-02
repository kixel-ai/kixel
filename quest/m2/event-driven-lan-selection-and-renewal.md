# [M] Fix wildcard LAN bridge exclusion, ambiguous renewal, and event-driven roam

## Goal

Fix wildcard `--cluster-listen` private LAN address selection and renewal in
`crates/kixel/src/control/lan.rs` and `crates/kixel/src/control.rs` (and
`rattle/kixel_control/src/{lan,lifecycle}.rt` once PR `#50` merges) by:

1. Excluding local container/virtual bridges from wildcard fallback so a node
   whose default route is public fails loud instead of silently enrolling an
   unreachable bridge address (`#44`), while keeping explicit
   `--cluster-listen <ip>:<port>`, no-default-route LANs, and VPN/Tailscale
   interfaces working.
2. Keeping certificate renewal working for an already-enrolled address that
   remains assigned on its interface even when a second private interface later
   introduces ambiguity (`#45`), while keeping startup selection strict.
3. Replacing the 5 s `getifaddrs` polling loop in `control.rs` with
   event-driven OS address/route change notifications (`NETLINK_ROUTE` on
   Linux, `PF_ROUTE` routing socket on macOS) so LAN IP roams trigger
   immediately with zero idle polling.

Non-goals: weakening startup strictness to guess among multiple ambiguous
non-bridge LAN interfaces; adding STUN/ICE/NAT traversal; rewriting the control
HTTP/SSE transport.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Fix `#44` (exclude local container bridges on wildcard fallback) and `#45`
  (renew an already-enrolled still-assigned IP on later ambiguity), and replace
  the 5 s `getifaddrs` polling loop with OS route/address notifications now.**
  ✅ Fixes both production footguns at their root cause and eliminates the 5 s
  polling crutch on Linux and macOS (rejected: keeping 5 s polling until `m3`
  Wave 2; closing `#45` as wontfix).

Implementation guidance:

1. **Interface-aware candidate classification (`control/lan.rs` + `kixel_control` if merged):**
   - Extend `Candidates` to carry `(ip, interface_name, interface_kind)` (or a
     `local_bridge: bool` flag derived from OS metadata):
     - On Linux, detect local software bridges via `/sys/class/net/<if>/bridge`
       (and standard virtual bridge/container devices such as `docker*`,
       `br-*`, `virbr*`, `cni*`, `podman*` when sysfs is unavailable) without
       excluding VPN/mesh interfaces (`tailscale*`, `wg*`, `tun*`, `utun*`).
     - On macOS, classify local `bridge*` interfaces as bridges while keeping
       physical LAN and `utun*` VPN/Tailscale interfaces eligible.
   - Selection rules:
     - Explicit non-wildcard `--cluster-listen <ip>:<port>` remains
       authoritative (still requiring a private IP and nonzero port).
     - Default-route-selected private IP always wins if eligible, even when it
       sits on a bridge (e.g. Proxmox/libvirt/NixOS/OpenWrt `vmbr0`/`br0`/`br-lan`
       carrying the real LAN default route).
     - Only in the no-route / public-default-route fallback, filter out local
       bridges; if exactly one unique private candidate remains, select it. If
       zero remain (including the only-bridge case), return an actionable error
       explaining that only local bridge interface(s) were found and to pass an
       explicit private IP on `--cluster-listen`.
   - Log the selected IP and interface name on every startup enrollment and
     renewal decision.
2. **Sticky-interface renewal under later ambiguity or route loss (`#45`):**
   - Track the enrolled `(ip, interface_name)` on `Installed`.
   - Keep startup selection strict. During running renewal, when no default
     route selects an eligible private IP, check whether the enrolled
     `(ip, interface_name)` is still present and operationally up **before**
     applying the fallback bridge filter — so both a LAN interface joined by a
     new private interface (`docker0`) and a default-route-enrolled bridge
     (`vmbr0`/`br0`) that temporarily loses its default route keep renewing on
     their enrolled address. If the enrolled IP disappeared or moved to another
     interface, keep refusing/waiting loudly rather than guessing.
3. **Event-driven OS address/route notifications (replace 5 s polling):**
   - On Linux, open a non-blocking `AF_NETLINK` / `NETLINK_ROUTE` socket
     subscribed to `RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_LINK |
     RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE` via Tokio `AsyncFd` (`AF_NETLINK`
     is already allowed by `nix/nixos.nix` since PR `#42`).
   - On macOS, open a non-blocking `PF_ROUTE` routing socket via `AsyncFd`
     listening for `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_IFINFO`, and route
     changes.
   - Subscribe to the notification socket **before** the initial `detect()` so
     no change between startup and watch is missed. On `ENOBUFS` (multicast
     overflow) or any watcher socket error, trigger an immediate full
     re-detect (and re-establish the watcher socket if needed) so dropped
     events never leave a dead IP advertised.
   - Convert both the renewal watch loop (`renew()` in `control.rs`) and the
     ambiguity/loss wait inside `replacement()` (`crates/kixel/src/control.rs:188`)
     from `state.detector.interval()` polling to awaiting the event stream
     (coalescing bursts with a drain-before-detect pass, zero periodic polling
     loop). Preserve the `Detector` trait seam so tests inject events
     deterministically without sleeps.
4. **Update operator documentation (`README.md`):**
   - Update `README.md` lines 25-34 (which currently state that a lone
     container bridge qualifies, that the node polls every five seconds, and
     that persistent ambiguity can expire the certificate) to match the new
     bridge-fallback exclusion, sticky-interface renewal, and event-driven roam
     behavior.
5. **Tests & fixtures:**
   - Unit + real-node fixtures in `crates/kixel/src/control/test/roam.rs`
     covering: `br0`/`vmbr0` carrying the default route (must still enroll),
     `docker0` + public default route (fails loud), multiple bridges,
     VPN/Tailscale (`utun`/`tailscale0`), no-default-route single LAN, IPv4 &
     IPv6 wildcard, `br0` enrolled via default route then losing its default
     route (with and without `tailscale0` present), `docker0` appearing after
     enrollment on `eth1` (keeps renewing `eth1`), enrolled `eth1` address
     disappearing while `docker0` exists (does not silently enroll `docker0`),
     route changes, `ENOBUFS` recovery triggering full re-detect, and
     event-driven roam notification triggering immediate re-enrollment
     (including from `replacement()`).
   - Verify refusal tests fail if bridge exclusion or ambiguity guards are
     removed.

Tests: `just ci` on Linux and macOS, plus `nix flake check` on Linux if
`nix/nixos.nix` or `Cargo.lock` changes.

## Hosts

- linux - verifies `NETLINK_ROUTE` notifications and `/sys/class/net` bridge classification
- macos - verifies `PF_ROUTE` notifications and macOS bridge/utun classification

## Closes

- [kixel-ai/kixel#44](https://github.com/kixel-ai/kixel/issues/44) - wildcard cluster listen can advertise an unreachable container bridge address
- [kixel-ai/kixel#45](https://github.com/kixel-ai/kixel/issues/45) - ambiguous LAN detection stops certificate renewal for an address that is still assigned

## Related

- [Build native Rattle control transport, state store, and rind TLS/X.509/CSR seam](/quest/m3/native-control-transport-and-rind-tls.md) - carries the bridge-exclusion and sticky-renewal state-machine contract into Wave 2 native Rattle control logic
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - carries the bridge-exclusion, sticky-renewal, and netlink/route-socket contract into `rattle/kixel_bin`
