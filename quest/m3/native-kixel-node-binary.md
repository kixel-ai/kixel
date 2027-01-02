# [M] Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime

## Goal

Assemble the complete native Rattle `kixel` executable (`rattle/kixel_bin`),
replacing `crates/kixel/src/main.rs` and every remaining Rust runtime/I/O
adapter (`crates/kixel/src/{cli,config,policy,proxy,udp,control}.rs` and
`integration*` tests) by wiring native Rattle CLI/config, `kixel_policy`,
`kixel_proxy`, and `kixel_control` / `kixel_control_io` directly onto
`moq-dev/moq`'s native-Rattle QUIC/MoQ/relay runtime and extracted `kixel-00`
Rattle crates, and prove parity across every end-to-end cache, mTLS peering,
revocation, anycast push/listen, `1:1` TCP/UDP proxy, headless mode, dynamic
LAN IP roam, stats reporting, and graceful shutdown invariant against real
native `kixel` nodes.

Non-goals: rewriting `crates/kixel-test-client` or switching `flake.nix` /
`release.yml` (handled next in
[native-test-client-and-packaging.md](/quest/m3/native-test-client-and-packaging.md));
or deleting `crates/kixel` before `kixel-test-client` and Nix/OCI packaging
cut over.

## Plan

1. **Wire the native Rattle `kixel` node event loop (`rattle/kixel_bin/src/`):**
   - Entry, CLI & config (`main.rt`, `config.rt`): implement CLI parsing,
     `KIXEL_*` env and secret-redaction guards, TOML/relay config resolution,
     URL/JWT/proxy validation, and static vs `--control` dispatch directly in
     native Rattle (re-using `rattle/kixel_hash` for fingerprint normalization;
     deferred from Wave 1 `mir2rs` per the 2027-01-02 audit decision so there is
     no throwaway Rust marshaling layer). Check parity including malformed
     claims, unknown fields, and `--help=`/`--version=` refusal.
   - Relay & admission loop: embed `moq-dev/moq`'s native-Rattle MoQ/QUIC relay
     and extracted `kixel-00` Rattle crates (`Service::Stream`,
     `Service::Datagram`, `Service::MoqPush`, `moq_auth`, `moq_json`,
     `moq_stats`) with `kixel_tls_rind` mTLS/JWT crypto, driving
     `kixel_policy` on every inbound peer/client session and `kixel_control`'s
     `Dials` + `Reporter` on every control snapshot.
   - Native TCP & UDP proxies (`proxy_io.rt`, `udp_io.rt`): drive `kixel_proxy`
     over native `std::net::{TcpListener, TcpStream, UdpSocket}` +
     `epoll`/`io_uring` (Linux) and `kqueue` (macOS), enforcing `TCP_NODELAY`,
     `TcpStream::set_zero_linger()` on incomplete TCP closes
     ([kixel-ai/rattle#253](https://github.com/kixel-ai/rattle/issues/253)),
     FD-headroom reservation for control/relay state, worker-release wait /
     bounded accept backoff on `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`, DNS
     multi-IP failover, direct live `Flow::send` dispatch (bounded handshake
     queue only while `DIAL` is in flight) with immediate worker-exit table
     reaping, idle eviction, and parity with the `m2` `swole` physics-limit
     benchmarks.
   - Private LAN IP discovery & roam (`lan_io.rt`): use `std::os::linux::net`
     `NETLINK_ROUTE` dump + multicast watcher (`RTM_GETADDR` /
     `RTMGRP_IPV4_IFADDR` / `RTMGRP_IPV6_IFADDR` / `RTMGRP_LINK` /
     `RTMGRP_IPV4_ROUTE` / `RTMGRP_IPV6_ROUTE` from `kixel-ai/rattle#248`,
     re-detecting on `ENOBUFS`) on Linux and `getifaddrs` + `PF_ROUTE` on macOS
     + non-sending UDP route probe, preserving default-route bridge
     eligibility, fallback bridge exclusion, and sticky-interface renewal in
     `kixel_control`'s `lan` state machine and reloading `leaf.pem` without
     dropping live listeners or proxies.
   - Cross-generation graceful drain & confinement: use `std::signal::Signals`
     (`SIGINT`/`SIGTERM`) across `snapshot.kixel` rebuilds, and declare
     explicit `specs/Allows.antt` syscall bounds + Linux Landlock confinement
     (matching `nix/nixos.nix` sandboxing, including `AF_NETLINK` added by
     [PR #42](https://github.com/kixel-ai/kixel/pull/42) when `services.kixel.control`
     is configured).
2. **Port the full real-node integration & refusal suite:**
   - Exercise every Plan-required invariant end-to-end against real native
     Rattle `kixel` binaries (covering everything in `crates/kixel/src/integration*`,
     `control/test*`, and `tests/env.rs`): in-network cache/fan-out, local mTLS
     peering + revocation + expiry rotation, client JWT admission & `dial`/`accept`
     isolation, `N:1` anycast `PUBLISH`/`LISTEN`, `1:1` TCP (including RST on
     abort) and UDP proxying across 2-node and 3-node meshes, headless mode,
     wildcard LAN IP roam, tier-only stats reporting, and cached offline
     restart.
   - Verify every refusal/revocation test fails if its guard is removed.
3. **Verification (proven vs. tested):**
   - **Proven (64-bit Rattle MIR, conditional on `kixel_tls_rind` axioms):**
     `rattle/kixel_bin` proves panic freedom and explicit `Allows.antt`
     confinement across the full node graph.
   - **Tested:** real multi-node native binary integration tests on
     `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

Tests: `snek prove --check kixel_bin`, native multi-node integration suite on
Linux (`x86_64`, `aarch64`) and macOS (`aarch64`), and `just ci`.

## Hosts

- linux - proves `rattle/kixel_bin` and exercises `epoll`/`io_uring`/`NETLINK_ROUTE`/Landlock
- macos - verifies `aarch64-darwin` native `kixel` binary end to end

## Required

- [Authorize client JWT dial and accept scopes for direct kixel-net tunnels](/quest/m2/client-jwt-tunnels.md) - settles client JWT `dial`/`accept` parity before cutting over
- [Support headless mesh and proxy-only mode without a public client listener](/quest/m2/headless-proxy-mode.md) - settles headless listener opt-out parity before cutting over
- [Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel](/quest/m2/extract-kixel-net.md) - moves `kixel-00` crates into `kixel-ai/kixel`
- [Port kixel-00 1:1 stream tunnels and datagram flows to native Rattle](/quest/m3/rattle-kixel-00-stream-datagram.md) - completes the native Rattle `Service::Stream` (`0x10`) and `Service::Datagram` (`0x11`) crates
- [Build native Rattle control transport, state store, and rind TLS/X.509/CSR seam](/quest/m3/native-control-transport-and-rind-tls.md) - provides HTTPS/SSE control client, state store, and `rind` TLS/X.509/CSR seam

## Waiting

- moq-dev/moq: native-Rattle MoQ/QUIC/relay runtime crates (covering QUIC/mTLS transport, `moq_relay`, `moq_auth`, `moq_json`, and `moq_stats`) are importable via `snek.toml` `[external]`. Check: an external Rattle program can instantiate a native MoQ/QUIC relay and mount `kixel-ai/kixel`'s `kixel-00` tunnel/flow/push crates without Rust `moq-relay`/`moq-tokio`.
- kixel-ai/rattle: [kixel-ai/rattle#253](https://github.com/kixel-ai/rattle/issues/253) (`TcpStream::set_zero_linger()`), `quest/m1/linux-quic-tcp-sockopts-affinity-netlink.md` + [kixel-ai/rattle#248](https://github.com/kixel-ai/rattle/issues/248) (`NETLINK_ROUTE` dump + multicast watcher covering `IFADDR`, `LINK`, and `ROUTE` groups, plus macOS `PF_ROUTE`), and [kixel-ai/rattle#10](https://github.com/kixel-ai/rattle/issues/10) (`io_uring` / UDP offload). Check: all three are present in the pinned `rattle` stdlib bundle.
- kixel-ai/snek: [kixel-ai/snek#597](https://github.com/kixel-ai/snek/issues/597) (`io_uring` hosted runtime) and [kixel-ai/snek#955](https://github.com/kixel-ai/snek/issues/955) (hosted Linux/macOS networking, `SO_LINGER`, `NETLINK_ROUTE` `IFADDR`/`LINK`/`ROUTE` + macOS `getifaddrs`/`PF_ROUTE`, signals, and `MacArm64` socket parity). Check: `snek` builds and runs `kixel_bin` on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

## Related

- [Align MoQ upstream priority, standby failover defaults, implementation tag, and two-phase drain](/quest/m2/moq-routing-and-relay-lifecycle.md) - sets upstream priority, standby failover, implementation tag, and two-phase drain parity
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - sets live peer grant, `jti` metadata, and hidden-publish exclusion parity
- [Enable TCP proxy 0-RTT early data, exact --expose path matching, and TCP protocol tagging](/quest/m2/proxy-zero-rtt-and-exact-expose.md) - sets TCP 0-RTT, exact `--expose`, and `"tcp"` protocol parity
- [Adopt totals-only moq_stats::Producer and single mounted report broadcast](/quest/m2/adopt-moq-stats-producer.md) - sets single-mounted totals-only telemetry parity
- [Add swole physics-limit benchmark suite for kixel proxy and relay hot paths](/quest/m2/swole-data-plane-benchmarks.md) - gates native `kixel_bin` data-plane throughput, PPS, and latency parity
- [Push 1:1 TCP proxy to hardware limits and remove hardcoded 128-connection cap](/quest/m2/zero-copy-tcp-proxy-hot-path.md) - sets the cap-free zero-copy TCP proxy contract carried into `proxy_io.rt`
- [Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O](/quest/m2/direct-batched-udp-proxy-hot-path.md) - sets the direct-flow batched UDP proxy contract carried into `udp_io.rt`
- [Fix wildcard LAN bridge exclusion, ambiguous renewal, and event-driven roam](/quest/m2/event-driven-lan-selection-and-renewal.md) - sets the bridge-exclusion, sticky-renewal, and event-driven roam contract carried into `lan_io.rt`
