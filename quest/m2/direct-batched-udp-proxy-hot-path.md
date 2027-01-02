# [M] Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O

## Goal

Redesign `rattle/kixel_proxy/src/udp.rt` and `crates/kixel/src/udp.rs` to
eliminate per-packet heap double-allocations, the intermediate live `Mailbox`
queue and worker wakeup, per-packet Tokio timer-wheel resets, single-packet
syscalls, 30 s full-table sweeps, and arbitrary `128`-session / `64`-packet
caps — then hillclimb against the `swole` benchmark suite until `1:1` UDP
proxy PPS and bandwidth approach the kernel + `kixel-net` hardware ceiling,
keeping only measured wins and filing upstream `moq-dev/moq` issues for any
verified `kixel-net` bottleneck.

Non-goals: relaxing the `65_507`-byte UDP payload bound, DNS multi-IP ICMP
failover, `UNSUPPORTED_PROTOCOL` refusal, idle session reclamation, or clean
worker drain; adding arbitrary constant session/queue caps as crutches;
modifying TCP proxying (owned by
[zero-copy-tcp-proxy-hot-path.md](/quest/m2/zero-copy-tcp-proxy-hot-path.md)).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Optimize `crates/kixel/src/udp.rs` and `rattle/kixel_proxy/src/udp.rt` in
  `m2` now rather than waiting for `m3` Wave 2.** ✅ Removes the double-copy
  UDP bottleneck immediately and carries the redesigned `kixel_proxy` state
  machine straight into native `kixel_bin` (rejected: deferring until Wave 2).
- **Remove the hardcoded `128`-session and `64`-packet live queue caps: stream
  directly to `kixel_net::datagram::Flow::send(&self)` once dialed (tiny
  bounded queue only while `DIAL` is in flight) and rely on `kixel-net`'s fair
  byte-budget backpressure (`Half::push`/`Half::take`) + OS limits.** ✅
  Eliminates an entire queue layer, lock, waker ping-pong, and second heap copy
  per packet while keeping peer resources bounded by design instead of
  constants (rejected: configurable CLI caps; raising the 128/64 constants).

Implementation guidance:

1. **Profile the frozen `swole` baseline first and compute hardware limits:**
   - Measure raw loopback `UdpSocket` PPS/GB/s, `kixel-net` datagram flow
     throughput, and `kixel` UDP proxy PPS/bandwidth across 64 B / 1200 B /
     near-MTU payloads and 1 / 32 / 256+ concurrent flows, naming the exact
     profiled limiters before changing code.
2. **Delete the intermediate live UDP queue (`rattle/kixel_proxy/src/udp.rt` + `udp.rs`):**
   - Because `kixel_net::datagram::Flow::send` takes `&self` and already
     enforces fair byte-budgeted drop-oldest backpressure, replace `Session`'s
     permanent `64`-packet `VecDeque<Vec<u8>>` + `kio::Lock<Mailbox>` + waker
     wakeup + double `to_vec()` with a two-state session lifecycle proven in
     `rattle/kixel_proxy/src/udp.rt`:
     - `Dialing`: small bounded handshake buffer holding only packets arriving
       before `DIAL`/`ACCEPT` completes;
     - `Live`: direct zero-queue dispatch to `Flow::send(bytes)` from the
       receive loop (zero intermediate lock, zero task wakeup, zero second
       allocation).
   - Remove the arbitrary `128`-session cap from `Sessions` and `Permits` in
     `rattle/kixel_proxy`. Preserve FD headroom for relay and control state
     (sharing the `RLIMIT_NOFILE`-derived headroom guard with
     [zero-copy-tcp-proxy-hot-path.md](/quest/m2/zero-copy-tcp-proxy-hot-path.md)
     so a peer opening up to `kixel-net`'s 1024-flow limit on `--expose` cannot
     starve `control.rs` `snapshot.json` writes into `EMFILE` shutdown,
     refusing excess `--expose` flows with `RefuseCode::NO_CAPACITY`).
   - **Immediate session reaping on worker exit (no 30 s sweep leak):** when a
     dial worker exits (idle timeout, flow close, dial failure, cancellation,
     or panic), its drop guard must immediately remove its `SocketAddr` entry
     from the listener's session table and drop the shared `Flow` handle (so
     short-lived client source ports never accumulate entries or hold open
     flows against the peer's 1024-flow limit).
   - Keep `65_507`-byte `fits_packet`, DNS `Targets` failover, and idle
     eviction proven in AnTT, then run `just mir` and `just rattle`.
3. **Eliminate per-packet timer churn, heap allocs, and single-packet syscalls
   (hillclimb one hypothesis per commit, revert non-wins):**
   - **Zero per-packet timer resets:** replace `idle.as_mut().reset(Instant::now() + idle_timeout())`
     on every packet with a relaxed atomic/monotonic `last_active` timestamp
     (e.g. coarse seconds/millis since start) checked only when a coarse idle
     timer fires — zero Tokio timer-wheel mutations on the packet hot path.
   - **Bounded-retention packet slabs (no small-packet slab pinning):** receive
     into reusable `BytesMut` slabs without letting small datagrams pin whole
     65,507-byte `recvmmsg` buffers while a peer link stalls (because
     `kixel-net`'s `Half::push` charges only `payload.len() + size_of::<Bytes>()`).
     Copy small payloads into exact-sized `Bytes` (or compactly packed bounded
     slabs whose retained capacity stays within a small constant factor of
     `payload.len()`), eliminating the current double `to_vec()` copy while
     bounding memory under stalled links.
   - **Batched socket I/O & multi-core scaling:** use `recvmmsg` / `sendmmsg`
     (and UDP GRO/GSO where supported on Linux, chosen at setup time with clean
     platform support on macOS) and evaluate hash-table fast lookup
     (`FxHashMap` / open addressing) and `SO_REUSEPORT` multi-core receive
     workers (if `SO_REUSEPORT` is adopted, require an exclusive
     bind/ownership check before opening extra sockets plus a two-process
     refusal test so a second `kixel` node cannot silently share a `--dial`
     port) against the `swole` suite, keeping only measured gains (≥ 5
     alternating A/B trials via `quest gate`).
   - If profiling proves the remaining ceiling lives inside upstream
     `kixel-net` (e.g. `Half::push` lock contention or `Bytes` overhead), file
     a data-backed upstream issue in `moq-dev/moq` instead of adding a local
     workaround.
4. **Verify all real-node UDP proxy invariants and update cap tests:**
   - Replace the old hardcoded-128 cap tests (`UDP_MAX_SESSIONS` cases in
     `crates/kixel/src/udp/test.rs` and `crates/kixel/src/integration/proxy.rs:878`)
     with:
     - a real-node 256+ concurrent UDP flow test proving the artificial 128-cap
       cliff is gone,
     - a short-lived client churn test proving the session table returns to 0
       and peer flow slots are immediately reclaimed on worker exit,
     - a stalled-link small-packet memory test proving retained buffer capacity
       stays bounded (no 64 KiB slab pinning per 64 B datagram), and
     - a real-node FD-exhaustion survival test (under a tight `RLIMIT_NOFILE`)
       proving UDP `--expose` saturation never brings down control or relay
       state.
   - Keep every other real-node UDP integration and refusal test green
     (oversized `> 65_507` drops, DNS multi-IP ICMP failover,
     `UNSUPPORTED_PROTOCOL` refusal, idle flow eviction and clean restart
     without stale packet leaks, and graceful drain) and verify refusal/drop
     tests fail if their guards are removed.

Tests: `just prove`, `just rattle`, `just ci`, and ≥ 5 alternating A/B
`swole` benchmark trials under `quest gate`.

## Hosts

- linux - proves `rattle/kixel_proxy` and exercises `recvmmsg`/`sendmmsg`/GRO/GSO + `swole` A/B benchmarks
- macos - verifies macOS UDP proxy parity and fallback path selected at setup time

## Required

- [Add swole physics-limit benchmark suite for kixel proxy and relay hot paths](/quest/m2/swole-data-plane-benchmarks.md) - provides the frozen `swole` UDP benchmark and raw loopback ceiling

## Related

- [Enable TCP proxy 0-RTT early data, exact --expose path matching, and TCP protocol tagging](/quest/m2/proxy-zero-rtt-and-exact-expose.md) - adds exact-path enforcement on static UDP `--expose` mappings in `crates/kixel/src/udp.rs`
- [Push 1:1 TCP proxy to hardware limits and remove hardcoded 128-connection cap](/quest/m2/zero-copy-tcp-proxy-hot-path.md) - sibling hot-path optimization touching `rattle/kixel_proxy/src/tcp.rt` and `crates/kixel/src/proxy.rs`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits the direct-flow `kixel_proxy` contract and `swole` parity bar
