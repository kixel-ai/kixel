# Data plane benchmarks

Run from the repository root. The Nix runner matches the dev-only Swole
0.6.2 harness. Omit the base on a first run. For a change, pass a commit
that already contains these benches after `sim` or `bench`.

```sh
swole_suite() {
    quest gate nix develop --command nix shell github:kixel-ai/swole/6c7d5f12f2230b060d20cf5f1f787e5620995dd1 -c swole "$@"
}
swole_suite list --bench data_plane
swole_suite sim --bench data_plane --jobs 4
swole_suite bench --bench data_plane
swole_suite inspect 'udp::proxy[1x1200]' --bench data_plane
```

Use `--filter 'tcp::raw[1]'` or `--filter 'tcp::proxy[1]'` to alternate
matched cases. Save `--json` for at least five trials per side and report
the median, range, CPU and load. Sim models userspace with simulated
loopback. Only bench includes the host kernel. Compare like fingerprints
and check work counters before comparing costs.

## What one call delivers

- TCP bulk sends 1 MiB on one stream or 64 KiB each on 16 or 256
  concurrent streams. Setup tags each eight-byte word with its stream
  and position. Before each timed call, stamp every 16 KiB chunk with
  the round number to catch stale data at the same offset too.
  `endpoint_io_calls` counts successful payload
  reads and writes at the two test endpoints, excluding would-block,
  readiness and internal proxy syscalls. RPC measures one 64-byte
  request and its 64-byte echo. Swole verifies every received buffer
  after each call so bulk comparisons stay outside the timed region.
- UDP names are flows × payload bytes. 1472 bytes fills a 1500-byte IPv4
  packet with UDP and no IP options. Setup exchanges one packet each way.
  `raw` and `proxy` measure client to target. `raw_reply` and `proxy_reply`
  measure target to client separately. A single flow sends 32 packets.
  With 32 or 256 resident flows, each sends one packet in batches of 32.
  Multiply items/s by payload size for bytes/s. Each source, packet ID,
  round tag, length and payload must match, allowing reordering within
  each burst. One deadline covers all receives in each burst, using
  the proxy target connection budget (currently five seconds). A lost
  packet fails the sample with the missing count.
- Local fan-out sends a 16 KiB frame through one in-memory MoQ Lite
  session into the relay cache. All 1, 8 or 64 readers must be pending
  with independent wakers before publication. Each reader checks
  the timestamp and group boundary. After each call Swole checks all
  received payloads against the source frame, and the edge
  session's traffic must show one upstream subscription and exactly one
  frame's ingress per round. Throughput counts local bytes. Subtract
  the one-reader cost and divide by N−1 for average marginal cycles or
  allocations per waiting reader. This includes registering, waking and
  polling the reader futures in `FuturesUnordered` each round.

Raw and proxied traffic use the same Tokio clients, targets and validation
on IPv4 loopback. Proxy runs add the node's dial and expose workers on a
single embedded relay cluster, including the local kixel-net switch.
The package’s existing test dependencies enable moq-relay’s `_test` and
kio simulation bookkeeping in these binaries. That overhead affects the
proxy and cache paths, so compare builds with the same features.
Connection setup and teardown, remote peer transport, TLS and admission
are outside these measurements. The standard cases use one current-thread
runtime. For native scaling compare `raw_workers` and `proxy_workers`
at 16 TCP streams or 32×1200 UDP on two and four Tokio workers. Both
use one driving task for all endpoints, so the raw row measures that
driver's loopback ceiling. The workers run the proxy tasks. Swole marks
multithreaded simulations as sampled.

On Unix the 128- and 256-client fixtures raise the process's soft
descriptor limit as needed within its inherited hard limit. The largest
TCP case needs 1024 connected sockets plus listeners and runtime fds.
The 256-wide cases use two mappings so UDP stays within its current
128-session cap while keeping steady-state TCP cases comparable.
The UDP `capacity` case holds 128 active clients on one mapping and
checks another 128 session drops at dial (TCP's hardcoded 128-connection
cap was replaced with dynamic `RLIMIT_NOFILE` headroom, covered by the
child-process `tests/fd_exhaustion.rs` integration test). `drop_tail` holds a UDP dial unanswered and checks the first
packet plus 64 queued packets survive, with one drop. A second flow
synchronizes the listener. Pressure cases include the cost of observing
refusals and warnings. Update their expectations when changing admission
policy and keep the steady-state cases comparable.

Full payload comparisons gate the compact checksums. Unexpected errors
fail the run. Successful rows report zero errors and zero drops outside
the pressure cases. Divide per-call counters by delivered bytes or packets
to compare cycles and heap cost.
