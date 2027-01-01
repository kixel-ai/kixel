# [S] Rewrite TCP and UDP proxy state machines into proven Rattle crate kixel_proxy

## Goal

Rewrite all pure `1:1` TCP and UDP proxy state machines from
`crates/kixel/src/proxy.rs` and `crates/kixel/src/udp.rs` into a proven
single-owner sans-IO `#![never_panics]` `#![total]` Rattle crate
(`rattle/kixel_proxy`), wire `crates/kixel/src/{proxy,udp}.rs` onto its
`mir2rs` output, and delete the replaced hand-written Rust state logic while
preserving all existing `proxy/test.rs`, `udp/test.rs`, and real-node proxy
integration tests.

Non-goals: replacing Tokio TCP/UDP sockets or `kixel-net` runtime handles yet
(those move in [native-kixel-node-binary.md](/quest/m3/native-kixel-node-binary.md)).

## Plan

1. **Design pure sans-IO TCP and UDP proxy cores (`rattle/kixel_proxy/src/`):**
   - `tcp.rt` (from `crates/kixel/src/proxy.rs`):
     - Bounded connection-permit tracker (`PROXY_MAX_CONNECTIONS = 128`,
       returning `RefuseCode::NO_CAPACITY` on exhaustion and releasing permits
       linearly on close).
     - Bidirectional bridge close/RST state machine (`ProxyTcp` completion
       invariant: only EOF in both `tcp->tunnel` and `tunnel->tcp` marks a
       normal close; any early error, timeout, or drop demands `RST` via
       zero-linger).
     - Accept-error classifier (`Transient` retry for `ConnectionAborted` /
       `Interrupted` / `ConnectionReset` / `WouldBlock`, `ResourceExhausted`
       100 ms backoff for `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, and Windows
       `WSAEMFILE`, or `Fatal`) and timeout budget invariants
       (`TARGET_TIMEOUT = PROXY_DIAL_TIMEOUT / 2`).
   - `udp.rt` (from `crates/kixel/src/udp.rs`):
     - Bounded `Sessions` table (`UDP_MAX_SESSIONS = 128`,
       `UDP_SESSION_QUEUE = 64`, `UDP_IDLE_TIMEOUT = 60s`,
       `UDP_MAX_PACKET = 65_507`) handling dispatch, full-queue packet drop,
       closed-session eviction/re-creation, idle expiry, and session-limit
       rejection.
     - `TargetSocket` deduplicated multi-IP address iterator and ICMP error
       classifier (`PacketAction::{Retry, Drop, End}`: before first reply,
       `ConnectionRefused`/`ConnectionReset` advances to next resolved address
       or ends; after first reply or on transient errors/`EMSGSIZE`, drops the
       packet without tearing down the flow).
     - Expose protocol check (`incoming.protocol() == "udp"` else
       `RefuseCode::UNSUPPORTED_PROTOCOL`).
2. **Prove boundedness and close invariants in AnTT (`rattle/kixel_proxy/specs/`, `proofs/`):**
   - **Capacity bounds:** active TCP permits never exceed
     `PROXY_MAX_CONNECTIONS`; active UDP sessions never exceed
     `UDP_MAX_SESSIONS` and queued packets per session never exceed
     `UDP_SESSION_QUEUE`.
   - **Unambiguous TCP RST:** `needs_zero_linger_rst()` is `false` if and only
     if both half-closes completed cleanly.
   - **Address deduplication & termination:** `TargetSocket` failover visits
     each unique address at most once and always terminates.
3. **Wire `crates/kixel/src/{proxy,udp}.rs` onto `mir2rs` and verify:**
   - Thin `proxy.rs` and `udp.rs` down to socket/channel/timer I/O loops
     driving `kixel_proxy` via `mir2rs`.
   - Keep `proxy/test.rs`, `udp/test.rs`, and multi-node TCP/UDP proxy
     integration tests green, run `snek prove --write` + `snek upload` +
     `snek rs materialize`, and verify refusal and capacity-limit tests fail if
     their Rattle guards are removed.

Tests: `snek prove --check kixel_proxy`, `snek upload --check`, and `just ci`.

## Required

- [Set up snek and rattle workspace scaffolding with a first proven mir2rs crate](/quest/m3/snek-workspace-setup.md) - provides `snek.toml` and `mir2rs` build wiring
