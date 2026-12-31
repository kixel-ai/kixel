# [M] Harden TCP and UDP proxy bounds, lifecycle, and target handling

## Goal

Harden `kixel`'s explicit `1:1` TCP and UDP proxies (`crates/kixel/src/proxy.rs`,
`crates/kixel/src/udp.rs`, `crates/kixel/src/main.rs`) so exposed UDP paths
enforce a concurrency cap against remote FD/memory DoS, both TCP and UDP expose
paths resolve and connect to local targets before accepting incoming
tunnels/flows, all proxy listeners shut down cleanly and fail loud on fatal
errors, UDP dial session tracking cannot leak slots on panic or close, UDP
target fallback handles dual-stack and ICMP errors deterministically, and TCP
proxies deliver low-latency, unambiguous reset semantics.

Non-goals: CLI flag/subcommand changes or typed config parsing (owned by
[cli-config-policy-hardening.md](/quest/m1/cli-config-policy-hardening.md));
adding new proxy protocols beyond TCP and UDP; or dynamic `--control`
reconfiguration (owned by [control-client.md](/quest/m1/control-client.md)).

## Plan

Decided 2026-12-31 with the maintainer (`/quest-plan`, read-only bug hunt):

- **Plan proxy runtime hardening in `m1` and gate `v0.1.0` on it.** ✅ Fixes
  the remote UDP expose FD/memory DoS, detached shutdown leaks, and UDP session
  slot leaks before cutting `v0.1.0`, and is unblocked immediately while
  [control-client.md](/quest/m1/control-client.md) waits on upstream (rejected:
  shipping `v0.1.0` without gating on these fixes; dropping without quests).

Implementation guidance:

1. **Bound `udp::spawn_expose` concurrency (`crates/kixel/src/udp.rs`):**
   - Gate incoming UDP expose flows with an `Arc<tokio::sync::Semaphore>`
     bounded to `UDP_MAX_SESSIONS` (128, matching `udp::run_dial` and TCP
     `PROXY_MAX_CONNECTIONS`).
   - When no permit is available, refuse immediately with
     `kixel_net::stream::RefuseCode::NO_CAPACITY` before spawning a task,
     binding a local `UdpSocket`, or allocating the 64 KiB packet buffer.
2. **Connect to local targets before accepting incoming tunnels/flows
   (`proxy.rs`, `udp.rs`):**
   - In both TCP `run_expose` and UDP `spawn_expose`, acquire the capacity
     permit and resolve/connect the local target (`TcpStream::connect` /
     `connect_target`) under `PROXY_DIAL_TIMEOUT` *before* calling
     `incoming.accept()`.
   - On target refusal, DNS error, or connect timeout, call
     `incoming.refuse(kixel_net::stream::RefuseCode::REFUSED)` instead of
     accepting and immediately resetting — preserving `kixel-net`'s refusal
     semantics (`Error::Refused` = never opened vs. `Error::Reset`) and pool
     failover to healthy replicas.
   - Ensure cancelling/dropping an in-flight `Incoming` on shutdown also refuses
     cleanly.
3. **Graceful shutdown and fail-loud error propagation (`proxy.rs`, `udp.rs`,
   `main.rs`):**
   - Wire `relay.shutdown_trigger()` (or a managed handle returned by
     `spawn_proxies`) into every TCP/UDP `expose` and `dial` task so shutdown
     drops every `kixel_net::{stream,datagram}::Acceptor` (whose `poll_accept`
     otherwise stays `Poll::Pending` forever) and closes all bound local dial
     sockets cleanly.
   - Propagate fatal listener errors from `run_dial` (TCP and UDP) and panics
     from `admit_loop` to the node shutdown path rather than logging and
     leaving the daemon running half-dead.
4. **Make UDP `Sessions` zombie leaks unrepresentable and harden `run_dial`
   (`udp.rs`):**
   - Delete the redundant `Arc<AtomicBool>` (`closed`) flag on `Session` and
     derive liveness solely from `mpsc::Sender::is_closed()`, which flips
     automatically on both normal exit and panic.
   - Distinguish `TrySendError::Closed(packet)` from `TrySendError::Full(_)` in
     `run_dial`: on `Closed`, immediately evict the dead entry and spawn a
     fresh session with `packet`; log the queue-full drop warning only on
     `Full`.
   - Handle transient `recv_from` errors (`Interrupted`, `WouldBlock`,
     `ConnectionReset`, `ConnectionRefused`) in `run_dial` instead of exiting
     the listener task permanently.
5. **Deterministic UDP `TargetSocket` fallback (`udp.rs`):**
   - Track tried/failed candidate addresses on `TargetSocket` rather than
     resetting `fallback_attempts` to `0` on every incoming datagram from
     `flow`, so a permanently refused dual-stack target does not re-bind and
     re-connect sockets on every packet.
   - Check and handle errors when resending the pending packet after switching
     candidates instead of ignoring them with `let _ = target.socket.send(...)`.
   - Tolerate transient per-packet ICMP/path errors (`HostUnreachable`,
     `NetworkUnreachable`, `MessageTooLong`) without tearing down an active
     flow.
6. **TCP proxy latency, reset propagation, and portable accept handling
   (`proxy.rs`):**
   - Enable `tcp.set_nodelay(true)` on both dialed and exposed `TcpStream`s to
     avoid Nagle + delayed-ACK stalls over QUIC tunnels.
   - Call `tcp.set_zero_linger()` in `run_dial` when `tunnels.dial` or
     `answer.accepted()` fails or times out so local TCP clients observe a RST
     rather than a clean 0-byte FIN.
   - Guard `proxy_tcp_to_tunnel`'s write loop against `Ok(0)` writes to prevent
     an infinite busy loop.
   - Replace hardcoded raw errno `Some(23 | 24)` in `run_dial` with portable
     transient-accept error classification covering `EMFILE`/`ENFILE`/`ENOBUFS`/
     `ENOMEM` on Unix and `WSAEMFILE` on Windows.

Tests:

- Deterministic unit/state-machine tests covering:
  - `Sessions`: capacity cap, closed/panicked task eviction with zero leaked
    slots, and immediate recovery when a client sends after its prior session
    exited.
  - `TargetSocket`: dual-stack `ConnectionRefused` fallback onto a working
    candidate, and bounded exhaustion when all candidates refuse.
  - `udp::spawn_expose`: `RefuseCode::NO_CAPACITY` refusal past the concurrency
    cap, `RefuseCode::UNSUPPORTED_PROTOCOL` refusal for non-UDP flows, and
    `RefuseCode::REFUSED` when target setup fails before accept.
  - TCP `run_expose` and `run_dial`: `RefuseCode::REFUSED` on unreachable
    target before accept, RST propagation to local TCP clients on refused dial,
    and clean proxy shutdown (bound TCP and UDP dial ports immediately
    rebindable after `stop_node`).
- Migrate the four UDP integration tests in `crates/kixel/src/integration.rs`
  to configure inbound peers through `Cli::resolve()` (`inbound_tunnel_endpoint`)
  instead of mutating `policy.peers` directly.
- Plus `just check`.

## Related

- [Harden CLI, config validation, policy admission, and test proofs](/quest/m1/cli-config-policy-hardening.md) - typed proxy endpoints and upfront config validation
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - relies on clean proxy shutdown during live `kixel` cluster rebuilds
