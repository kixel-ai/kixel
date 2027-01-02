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
2. **Delete crutches in `rattle/kixel_proxy/src/tcp.rt` and `crates/kixel/src/proxy.rs`:**
   - Remove the hardcoded `128` `Permits` pool and `Arc<Mutex<Permits>>` lock
     on every accepted connection; rely on `kixel-net`'s peer/stream capacity
     limits and OS FD/memory admission errors (`EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`,
     mapping capacity exhaustion to `RefuseCode::NO_CAPACITY` without an
     arbitrary 128 ceiling or blind 100 ms sleep crutch).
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
     accept scaling (`SO_REUSEPORT` or direct task spawning without central
     `JoinSet` contention) and keep only verified wins (≥ 5 alternating A/B
     trials via `quest gate`).
   - If profiling proves the remaining ceiling lives in upstream `kixel-net` or
     `moq-tokio` (e.g. `pipe::Store` locking or QUIC stream pacing), file a
     data-backed upstream issue in `moq-dev/moq` instead of adding a local
     workaround.
4. **Verify all real-node TCP proxy invariants:**
   - Keep every real-node integration and refusal test green (`TCP_NODELAY`,
     zero-linger RST on abort, refusal on target failure/timeout, 256+
     concurrent streams without artificial 128-cap refusal, graceful drain) and
     verify refusal/RST tests fail if their guards are removed.

Tests: `just prove`, `just rattle`, `just ci`, and ≥ 5 alternating A/B
`swole` benchmark trials under `quest gate`.

## Hosts

- linux - proves `rattle/kixel_proxy` and runs `swole` A/B benchmarks

## Required

- [Add swole physics-limit benchmark suite for kixel proxy and relay hot paths](/quest/m2/swole-data-plane-benchmarks.md) - provides the frozen `swole` TCP benchmark and raw loopback ceiling

## Related

- [Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O](/quest/m2/direct-batched-udp-proxy-hot-path.md) - sibling hot-path optimization touching `rattle/kixel_proxy/src/udp.rt` and `crates/kixel/src/udp.rs`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits the cap-free `kixel_proxy` TCP contract and `swole` parity bar
