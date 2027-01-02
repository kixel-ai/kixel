# [S] Add swole physics-limit benchmark suite for kixel proxy and relay hot paths

## Goal

Add a repeatable [swole](https://github.com/kixel-ai/swole) benchmark suite
(`benches/`) covering `kixel`'s core data-plane hot paths — `1:1` TCP proxying,
`1:1` UDP datagram proxying, and `1:N` local MoQ cache fan-out — alongside
raw kernel/loopback reference baselines so every future optimization and the
`m3` Wave 2 native Rattle cutover can be measured against hardware physics
limits (bandwidth, packets/sec, cycles/byte, cycles/packet, allocations, and
core scaling) rather than guesswork.

Non-goals: optimizing `proxy.rs`, `udp.rs`, or `rattle/kixel_proxy` in this
quest (handled immediately after by
[zero-copy-tcp-proxy-hot-path.md](/quest/m2/zero-copy-tcp-proxy-hot-path.md)
and
[direct-batched-udp-proxy-hot-path.md](/quest/m2/direct-batched-udp-proxy-hot-path.md));
adding hand-rolled wall-clock timing loops outside `swole`.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Land the `swole` physics-limit benchmark suite in `m2` now (before
  optimizing TCP/UDP proxies) and reuse the same suite to gate `m3` Wave 2
  native `kixel_bin`.** ✅ Freezes an apples-to-apples harness with hardware
  ceilings first (per `quest context perf`) so every hot-path change keeps only
  measured gains (rejected: deferring benchmarks until `m3` Wave 2).

Implementation guidance:

1. **Add `swole` benchmark harness under `crates/kixel/benches/`:**
   - Follow `quest context rust` (`swole sim <base>` for deterministic
     iteration/gates, `swole bench <base>` for wall-clock/hardware runs; never
     hand-rolled timing).
   - Because `crates/kixel` is currently binary-only (no `src/lib.rs`), split a
     thin `crates/kixel/src/lib.rs` (keeping `crates/kixel` unpublished with
     `main.rs` delegating to it, and zero private `_` Cargo features) so
     `crates/kixel/benches/` drives `run_expose`, `run_dial`, `udp`, and relay
     fan-out in-process — giving `swole sim` direct visibility into cycles,
     syscalls, and allocations without cross-process blind spots.
   - Keep benchmark-only dev-dependencies out of default binary features and
     keep `nix build .#kixel --no-link` fast and offline-reproducible.
2. **Cover all three hot paths plus hardware reference ceilings:**
   - **TCP proxy (`1:1` `--expose` / `--dial`):**
     - Raw loopback `TcpStream` ceiling baseline (throughput GB/s, syscalls).
     - `kixel` TCP proxy single-stream bulk throughput, multi-stream
       concurrency (e.g. 1, 16, 256+ streams — exposing the current 128-permit
       cliff), and small-payload RPC ping-pong latency.
   - **UDP proxy (`1:1` `--expose` / `--dial`):**
     - Raw loopback `UdpSocket` ceiling baseline (PPS, GB/s).
     - `kixel` UDP proxy single-flow and multi-flow PPS & bandwidth (64 B,
       1200 B, and near-MTU payloads; 1, 32, 256+ flows — exposing the current
       128-session cliff, 64-packet drop-tail cliff, and per-packet heap
       allocations).
   - **Local MoQ cache fan-out (`1 -> N` subscribers):**
     - Measure upstream bytes vs. local fan-out throughput for `N = 1, 8, 64`
       local subscribers, verifying 1x upstream copy and measuring marginal
       CPU/allocation cost per subscriber.
   - Emit work counts (bytes, packets, streams/flows), error/drop counts, and
     correctness checksums so benchmarks cannot silently pass by dropping data
     or skipping work.
3. **Document the baseline physics budget:**
   - Record the measured baseline vs. raw loopback/CPU ceiling and primary
     profiled limiters in the PR summary (≥ 5 alternating trials via
     `quest gate`) so the TCP and UDP optimization quests start from measured
     bottlenecks, not guesses.

Tests: `just ci`, `swole sim` / `swole bench` smoke verification under
`quest gate`, and `nix build .#kixel --no-link` (plus `nix flake check` on
Linux if `Cargo.lock` changes).

## Hosts

- linux - runs `swole` benchmarks and `nix flake check` after `Cargo.lock` updates
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Related

- [Push 1:1 TCP proxy to hardware limits and remove hardcoded 128-connection cap](/quest/m2/zero-copy-tcp-proxy-hot-path.md) - hillclimbs TCP proxy throughput and latency against this suite
- [Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O](/quest/m2/direct-batched-udp-proxy-hot-path.md) - hillclimbs UDP proxy PPS and bandwidth against this suite
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - verifies Wave 2 native `kixel_bin` meets or beats these physics-limit benchmarks
