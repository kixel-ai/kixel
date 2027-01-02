# [M] Push 1:1 TCP proxy to hardware limits and remove hardcoded 128-connection cap

## Goal

Remove artificial concurrency caps, accept-path lock contention, and extra
buffer copies from `rattle/kixel_proxy/src/tcp.rt` and
`crates/kixel/src/proxy.rs`, and iterate against the `swole` benchmark suite
until `1:1` TCP proxy throughput, concurrency, and latency approach the
underlying `kixel-net` + kernel loopback/QUIC hardware ceiling — keeping only
measured wins and filing upstream `moq-dev/moq` issues for any verified
bottleneck inside `kixel-net`/`moq-tokio`.

Non-goals: weakening `TCP_NODELAY`, `SO_LINGER(0)` RST-on-incomplete-close,
`RefuseCode` propagation, or graceful drain invariants; adding caching or
arbitrary constant caps as crutches; modifying UDP proxying (owned by
[direct-batched-udp-proxy-hot-path.md](/quest/m2/direct-batched-udp-proxy-hot-path.md)).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Optimize `crates/kixel/src/proxy.rs` and `rattle/kixel_proxy/src/tcp.rt` in
  `m2` now rather than waiting for `m3` Wave 2.** ✅ Delivers hardware-bound
  TCP proxy performance immediately and carries the proven cap-free
  `kixel_proxy` core straight into native `kixel_bin` (rejected: deferring
  optimization until Wave 2).
- **Delete the hardcoded `128`-connection `Permits` cap and `Arc<Mutex<Permits>>`
  bottleneck in `rattle/kixel_proxy/src/tcp.rt` and `crates/kixel/src/proxy.rs`.**
  ✅ Relies on upstream `kixel-net`'s stream/pipe flow-control limits and OS
  FD/memory admission pressure instead of an arbitrary 128-connection ceiling
  (rejected: configurable CLI caps; raising the constant).

Implementation guidance:

1. **Profile the frozen `swole` baseline first and compute hardware limits:**
   - Measure raw loopback `TcpStream` bandwidth, `kixel-net` stream pipe
     throughput, and `kixel` TCP proxy throughput/latency (1 stream and 256+
     concurrent streams), naming the exact profiled limiters (cycles/byte,
     syscalls/MiB, allocations/MiB, lock contention) before changing code.
2. **Delete the hardcoded `128` cap while preserving FD headroom and non-spinning accept recovery (`rattle/kixel_proxy/src/tcp.rt` and `crates/kixel/src/proxy.rs`):**
   - Remove the hardcoded `128` `Permits` constant and `Arc<Mutex<Permits>>`
     lock on every accepted connection.
   - **Reserve FD headroom for relay and control state:** raise the process
     soft `RLIMIT_NOFILE` toward `rlim_max` at startup (and set appropriate
     `LimitNOFILE` in `nix/nixos.nix`), and derive aggregate proxy socket
     headroom dynamically from `RLIMIT_NOFILE` minus reserved FDs for control
     snapshot writes (`state.write("snapshot.json", ...)`) and relay/cluster
     sockets — so a single peer opening up to `kixel-net`'s 1024-tunnel limit
     never starves `control.rs` into `EMFILE` shutdown. On `--expose`, refuse
     tunnels exceeding available FD headroom (or `EMFILE`/`ENFILE`) with
     `RefuseCode::NO_CAPACITY`.
   - **No busy-loop or FD starvation on local `accept()` (`run_dial`):**
     enforce the same shared FD headroom before/upon accepting in `run_dial`
     (pausing `accept()` until an active proxy worker releases its socket once
     the headroom is full, so local `--dial` bursts cannot consume the FDs
     reserved for control `snapshot.json` writes). If `listener.accept()` still
     returns `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` from external pressure, wait
     on worker socket-release notification with a bounded fallback backoff so
     `run_dial` never spins a CPU core or floods logs while a client sits in
     the listen backlog. Limit `RefuseCode::NO_CAPACITY` strictly to `--expose`.
   - Keep protocol/hygiene contracts in `rattle/kixel_proxy/src/tcp.rt`
     (`needs_zero_linger_rst`, socket error classification, setup deadlines
     preventing leaked FDs on hung remotes) proven in AnTT, and rematerialize
     via `just mir`.
3. **Eliminate hot-path copies and small-chunk syscalls (hillclimb one
   hypothesis per commit, revert non-wins):**
   - `proxy_tcp_to_tunnel`: read directly into a reusable `BytesMut` slab
     (sized for high BDP / QUIC stream windows instead of hardcoded 16 KiB) and
     hand frozen `Bytes` into `kixel_net::stream::SendStream::poll_write_buf`
     (which already accepts `Bytes` zero-copy via `buf.copy_to_bytes` in
     `kixel-net/src/stream/pipe.rs`) instead of passing `&[u8]` and triggering
     a memcpy + allocation on every 16 KiB read.
   - `proxy_tunnel_to_tcp`: request larger chunks from `RecvStream` and drain
     multiple immediately-ready chunks via `AsyncWrite::poll_write_vectored`
     (`writev`) to cut kernel transitions per megabyte.
   - Evaluate socket buffer sizing / `Workers` reaping overhead / per-core
     accept scaling (if `SO_REUSEPORT` is evaluated for multi-core accept,
     require an exclusive bind/ownership check first plus a two-process refusal
     test so a second `kixel` node cannot silently share a `--dial` port) and
     keep only verified wins (≥ 5 alternating A/B trials via `quest gate`).
   - If profiling proves the remaining ceiling lives in upstream `kixel-net` or
     `moq-tokio` (e.g. `pipe::Store` locking or QUIC stream pacing), file a
     data-backed upstream issue in `moq-dev/moq` instead of adding a local
     workaround.
4. **Verify all real-node TCP proxy invariants and update cap tests:**
   - Replace the old hardcoded-128 cap tests (`PROXY_MAX_CONNECTIONS` /
     `mapping_permits_match_owned_semaphore` in `crates/kixel/src/proxy/test.rs`
     and `tcp_proxy_refuses_connections_over_the_mapping_limit` at
     `crates/kixel/src/integration/proxy.rs:459`) with:
     - a real-node 256+ concurrent stream test proving the artificial 128-cap
       cliff is gone, and
     - a real-node FD-exhaustion survival test (under a tight `RLIMIT_NOFILE`)
       saturating both `--expose` and `--dial` listeners and proving excess
       `--expose` tunnels receive `RefuseCode::NO_CAPACITY` and `--dial` pauses
       without causing control `snapshot.json` writes or the relay to fail.
   - Keep every other real-node integration and refusal test green
     (`TCP_NODELAY`, zero-linger RST on abort, refusal on target
     failure/timeout, graceful drain) and verify refusal/RST tests fail if
     their guards are removed.

Tests: `just prove`, `just rattle`, `just ci`, and ≥ 5 alternating A/B
`swole` benchmark trials under `quest gate`.

## Hosts

- linux - proves `rattle/kixel_proxy` and runs `swole` A/B benchmarks

## Required

- [Add swole physics-limit benchmark suite for kixel proxy and relay hot paths](/quest/m2/swole-data-plane-benchmarks.md) - provides the frozen `swole` TCP benchmark and raw loopback ceiling

## Related

- [Enable TCP proxy 0-RTT early data, exact --expose path matching, and TCP protocol tagging](/quest/m2/proxy-zero-rtt-and-exact-expose.md) - sibling TCP proxy change in `crates/kixel/src/proxy.rs` and `rattle/kixel_proxy`
- [Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O](/quest/m2/direct-batched-udp-proxy-hot-path.md) - sibling hot-path optimization touching `rattle/kixel_proxy/src/udp.rt` and `crates/kixel/src/udp.rs`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits the cap-free `kixel_proxy` TCP contract and `swole` parity bar
