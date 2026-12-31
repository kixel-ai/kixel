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
     `connect_target`) *before* calling `incoming.accept()`.
   - Use a shorter expose-side target connect timeout (e.g. `5s`) than the
     dialer's `PROXY_DIAL_TIMEOUT` (`10s`) so a stalled local target times out
     and delivers its refusal before the dialer's answer timer expires.
   - On target refusal, DNS error, or connect timeout, call
     `incoming.refuse(kixel_net::stream::RefuseCode::REFUSED)` instead of
     accepting and immediately resetting — preserving `kixel-net`'s refusal
     semantics (`Error::Refused` = never opened vs. `Error::Reset`). Note that
     `kixel-net` only fails over TCP dials to another replica on
     `RefuseCode::NO_CAPACITY` (used for the concurrency cap) and does not fail
     over UDP flows.
   - Ensure cancelling/dropping an in-flight `Incoming` on shutdown also refuses
     cleanly.
3. **Graceful shutdown and fail-loud error propagation (`proxy.rs`, `udp.rs`,
   `main.rs`):**
   - Pass `relay.shutdown().clone()` (`shutdown::Observer`) into every TCP/UDP
     `expose` and `dial` task (or return a managed handle from `spawn_proxies`)
     so shutdown drops every `kixel_net::{stream,datagram}::Acceptor` (whose
     `poll_accept` otherwise stays `Poll::Pending` forever) and closes all
     bound local dial sockets cleanly.
   - Wire `relay.shutdown_trigger().clone()` into fatal listener error paths so
     fatal exits from `run_dial` (TCP and UDP) and panics from `admit_loop`
     trigger node shutdown and fail loud rather than logging and leaving the
     daemon running half-dead.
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
   - Once every resolved candidate has refused before any reply, end the flow
     cleanly so the next local client packet opens a fresh flow (re-resolving
     DNS and recovering automatically if the local service starts later) rather
     than pinning a dead flow open while packets keep resetting the idle timer.
   - Check and handle errors when resending the pending packet after switching
     candidates instead of ignoring them with `let _ = target.socket.send(...)`.
   - Tolerate transient per-packet ICMP/path errors (`HostUnreachable`,
     `NetworkUnreachable`, `MessageTooLong`) without tearing down an active
     flow.
6. **TCP proxy latency, reset propagation, and portable accept handling
   (`proxy.rs`):**
   - Enable `tcp.set_nodelay(true)` on both dialed and exposed `TcpStream`s to
     avoid Nagle + delayed-ACK stalls over QUIC tunnels.
   - Call `tcp.set_zero_linger()` in `run_dial` when a local connection is
     rejected at the concurrency limit *or* when `tunnels.dial` /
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
    candidate, and flow termination on candidate exhaustion so a subsequent
    packet recovers once the target comes up.
  - `udp::spawn_expose`: `RefuseCode::NO_CAPACITY` refusal past the concurrency
    cap, `RefuseCode::UNSUPPORTED_PROTOCOL` refusal for non-UDP flows, and
    `RefuseCode::REFUSED` when target setup fails or times out before accept.
  - TCP `run_expose` and `run_dial`: `RefuseCode::REFUSED` on unreachable or
    timed-out target before accept, RST propagation to local TCP clients on
    both connection-limit rejection and refused dial, and clean proxy shutdown
    (bound TCP and UDP dial ports immediately rebindable after `stop_node`).
- Migrate the four UDP integration tests in `crates/kixel/src/integration.rs`
  to configure inbound-only peers through `Cli::resolve()`
  (`inbound_tunnel_endpoint`) on the accepting side and drop the redundant
  manually-pushed `policy.peers` entries on the dialing side (where the
  outbound URL peer already registers the admission).
- Plus `just check`.

## Related

- [Harden CLI, config validation, policy admission, and test proofs](/quest/m1/cli-config-policy-hardening.md) - parallel quest; either order works (if this lands first it uses the existing string mappings, otherwise the typed mappings)
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - relies on clean proxy shutdown during live `kixel` cluster rebuilds
