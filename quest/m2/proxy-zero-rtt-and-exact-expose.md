# [S] Enable TCP proxy 0-RTT early data, exact --expose path matching, and TCP protocol tagging

## Goal

Recover `kixel-net`'s 0-RTT early-data pipelining on `1:1` TCP `--dial` proxies
and tighten static `--expose` path and protocol validation across TCP and UDP
proxies:

1. **TCP 0-RTT early data (`crates/kixel/src/proxy.rs`):** stop blocking
   `proxy_tcp_to_tunnel` behind `dialed.answer.accepted()` in `open_tunnel`;
   stream client TCP bytes into `dialed.send` immediately upon
   `tunnels.dial(...)` while concurrently awaiting `dialed.answer.accepted()`
   (bounded by `dial_timeout()`), so initial client bytes fly alongside `DIAL`
   and benefit from `kixel-net`'s `pipe::Replay` on `NO_CAPACITY` failover.
2. **Exact-path matching on static `--expose` (`crates/kixel/src/proxy.rs`,
   `crates/kixel/src/udp.rs`):** refuse any incoming TCP tunnel or UDP flow
   whose `incoming.path() != incoming.prefix()` with `RefuseCode::UNROUTABLE`
   so `--expose svc/db 127.0.0.1:5432` never accepts unintended suffix paths
   like `svc/db/other`.
3. **Explicit `"tcp"` protocol tag (`crates/kixel/src/proxy.rs`,
   `rattle/kixel_proxy`):** dial TCP proxies with `.with_protocol("tcp")` and
   check `incoming.protocol()` on TCP `--expose` (accepting `""` for backward
   compatibility or `"tcp"`, and refusing any other protocol with
   `RefuseCode::UNSUPPORTED_PROTOCOL`), matching UDP proxy's protocol check.

Non-goals: removing the hardcoded 128-connection cap or zero-copy/batched I/O
hillclimbing (owned by
[zero-copy-tcp-proxy-hot-path.md](/quest/m2/zero-copy-tcp-proxy-hot-path.md)
and
[direct-batched-udp-proxy-hot-path.md](/quest/m2/direct-batched-udp-proxy-hot-path.md));
upstream routing-layer exact `Claim` or retryable `RefuseCode::UNAVAILABLE`
(filed in [moq-dev/moq#15269](https://github.com/moq-dev/moq/issues/15269)).

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, MoQ API audit):

- **Enforce exact path match on static `--expose` (refusing suffixes with
  `RefuseCode::UNROUTABLE`) and dial/accept protocol `"tcp"` (also accepting
  `""` for backward compatibility, refusing others with
  `RefuseCode::UNSUPPORTED_PROTOCOL`).** ✅ Closes prefix-hijack/misrouting
  surprises on static service mappings and aligns TCP proxies with UDP's
  protocol guard without breaking existing clients that send an empty TCP
  protocol (rejected: keeping wildcard-suffix matching on static `--expose`;
  breaking empty TCP protocol immediately).

Agent decision:

- **Recover TCP 0-RTT early data by streaming `read -> dialed.send`
  concurrently with awaiting `dialed.answer.accepted()`.** ✅ `kixel-net`
  already splits `Dialed { send, answer }` and buffers early writes in
  `pipe::Replay` specifically so the first bytes leave with `DIAL` instead of
  paying an extra RTT.

Implementation guidance:

1. **Add proven `supports_tcp` helper in `rattle/kixel_proxy`:**
   - Mirror `supports_udp` (`b"udp"`) in `rattle/kixel_proxy` with
     `supports_tcp(protocol)` accepting `b""` or `b"tcp"` (and refusing
     everything else), prove it in AnTT, and rematerialize via `just mir`.
2. **TCP 0-RTT, exact-path, and `"tcp"` protocol (`crates/kixel/src/proxy.rs`):**
   - In `open_tunnel` / `run_dial`, dial with
     `kixel_net::stream::Dial::new(path).with_protocol("tcp")`.
   - Split the accepted `ProxyTcp` immediately after `tunnels.dial(...)`
     succeeds and run `proxy_tcp_to_tunnel(read, dialed.send)` concurrently
     with `tokio::time::timeout(dial_timeout(), dialed.answer.accepted())`
     followed by `proxy_tunnel_to_tcp(recv, write)`. If `answer.accepted()`
     times out or returns an error (such as `Refused`), cancel the send half
     cleanly and keep `tunnel_eof = false` so `ProxyTcp::drop` still delivers
     `SO_LINGER(0)` RST to the local client.
   - In `run_expose` (before acquiring a permit or connecting to the local TCP
     target):
     - if `incoming.path() != incoming.prefix()`, refuse with
       `RefuseCode::UNROUTABLE`;
     - if `!kixel_proxy::supports_tcp(incoming.protocol().as_bytes())`, refuse
       with `RefuseCode::UNSUPPORTED_PROTOCOL`.
3. **UDP exact-path guard (`crates/kixel/src/udp.rs`):**
   - In `spawn_expose` (before acquiring a permit or resolving/connecting to
     the local UDP target): if `incoming.path() != incoming.prefix()`, refuse
     with `RefuseCode::UNROUTABLE`.
4. **End-to-end real-node tests (`crates/kixel/src/integration/proxy.rs`):**
   - **TCP 0-RTT early data:** verify a client sending payload immediately on
     local TCP accept delivers those bytes as soon as the remote accepts
     (without blocking send behind `accepted()`), and verify a refused dial
     after early bytes are written still triggers a clean `SO_LINGER(0)` RST on
     the local TCP socket.
   - **Exact-path refusal (TCP and UDP):** dial `svc/db/extra` against
     `--expose svc/db ...` over both `Tunnels` and `Flows`, assert
     `RefuseCode::UNROUTABLE`, and confirm the local backend never receives a
     connection or datagram. Verify both refusal tests fail if the exact-path
     guard is removed.
   - **TCP protocol check:** dial a TCP `--expose` with `""` (succeeds),
     `"tcp"` (succeeds), and `"udp"`/`"http"` (refused with
     `RefuseCode::UNSUPPORTED_PROTOCOL`, backend untouched). Verify the refusal
     test fails if `supports_tcp` is removed.

Tests: `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`, and
native Linux `nix flake check`.

## Hosts

- linux - proves `rattle/kixel_proxy` via `just mir` + `just rattle` and runs `nix flake check`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check` after regenerating `rattle/kixel_proxy/src/generated/`

## Related

- [Push 1:1 TCP proxy to hardware limits and remove hardcoded 128-connection cap](/quest/m2/zero-copy-tcp-proxy-hot-path.md) - sibling TCP proxy optimization in `crates/kixel/src/proxy.rs` and `rattle/kixel_proxy/src/tcp.rt`
- [Push 1:1 UDP proxy to hardware limits with direct flow dispatch and batched I/O](/quest/m2/direct-batched-udp-proxy-hot-path.md) - sibling UDP proxy optimization in `crates/kixel/src/udp.rs` and `rattle/kixel_proxy/src/udp.rt`
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - inherits TCP 0-RTT, exact `--expose`, and `"tcp"` protocol parity
- [moq-dev/moq#15269](https://github.com/moq-dev/moq/issues/15269) - upstream exact-path `Claim`, retryable `RefuseCode::UNAVAILABLE`, and live PMTU updates on `datagram::Flow`
