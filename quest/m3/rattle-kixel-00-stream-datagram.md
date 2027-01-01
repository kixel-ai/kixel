# [M] Port kixel-00 1:1 stream tunnels and datagram flows to native Rattle

## Goal

Own and complete the native [Rattle](https://github.com/kixel-ai/rattle) port
of `kixel-00`'s `1:1` `Service::Stream` (`0x10`, `DIAL`/`ACCEPT` tunnels) and
`Service::Datagram` (`0x11`, datagram flow switch) wire codecs and sans-IO
state machines (originally `rs/kixel-net/src/{stream,datagram}` in `moq-dev/moq`,
which [`moq-dev/moq#14679`](https://github.com/moq-dev/moq/issues/14679)
explicitly excludes from its `link` + `Service::MoqPush` scope), together with
AnTT proofs (`#![never_panics]`, `#![total]`, credit/capacity bounds, claim
prefix isolation, and refusal/cancellation safety) and `mir2rs` bindings, so
`kixel-00` is 100% native Rattle with zero remaining hand-written Rust wire or
switch code before [native-kixel-node-binary.md](/quest/m3/native-kixel-node-binary.md)
cuts over.

Non-goals: duplicating `kixel-00` link control (`SETUP`/`AUTH`/`ROUTE`/`GOAWAY`)
or `Service::MoqPush` (`0x30`/`0x32`), which are owned by
[`moq-dev/moq#14679`](https://github.com/moq-dev/moq/issues/14679) and moved
into `kixel-ai/kixel` by [extract-kixel-net.md](/quest/m2/extract-kixel-net.md);
or wiring TCP/UDP OS sockets (owned by
[native-kixel-node-binary.md](/quest/m3/native-kixel-node-binary.md)).

## Plan

Decided 2027-01-01 (`/quest-review` finding #1):

- **Add a dedicated `[M]` `m3` quest owning the native Rattle port of
  `kixel-00` `Service::Stream` (`0x10`) and `Service::Datagram` (`0x11`)** so
  `extract-kixel-net.md` can move `stream/` and `datagram/` cleanly once
  upstream decouples them without either stalling on `#14679` or smuggling a
  ~5k-LOC port into an atomic move quest. If upstream `moq-dev/moq` ports
  `stream` and `datagram` to native Rattle before `extract-kixel-net.md` lands,
  this quest shrinks to verifying proofs, parity, and `mir2rs` wiring in
  `kixel-ai/kixel`.

Implementation guidance:

1. **Port `Service::Stream` (`0x10`) wire codec and switch (`rattle/kixel_stream/`):**
   - Implement `#![never_panics]` `#![total]` framing for `DIAL` / `ANSWER` /
     `RefuseCode` (`REFUSED`, `NO_CAPACITY`, `UNSUPPORTED_PROTOCOL`, etc.) and
     the single-owner sans-IO stream `Switch` (claim registration, duplicate
     claim refusal, prefix/auth scope intersection, peer-loss teardown,
     cancellation, and bounded pending-incoming capacity).
   - Prove duplicate-claim refusal, prefix/tenant isolation, bounded pending
     queues, and linear cleanup on peer loss in AnTT.
2. **Port `Service::Datagram` (`0x11`) wire codec and flow switch (`rattle/kixel_datagram/`):**
   - Implement `#![never_panics]` `#![total]` datagram flow framing (`DIAL` /
     `ACCEPT` / flow ID allocation / MTU path-limit enforcement) and the
     single-owner sans-IO `datagram::Switch` (claim prefix/auth scoping,
     per-peer and aggregate datagram bounds, backpressure, cancellation, and
     peer-loss teardown).
   - Prove bounded flow tables/queues, flow-ID uniqueness, and prefix isolation
     in AnTT.
3. **Wire `mir2rs` bindings, upload MIR, and delete migrated hand-written Rust `stream/` and `datagram/`:**
   - Emit/materialize `mir2rs` Rust bindings for the `kixel-00` crate, run
     `snek prove --write` + `snek upload` + `snek upload --check`, verify
     bidirectional parity and real-node TCP/UDP proxy + refusal tests pass, and
     delete the replaced hand-written Rust `stream/` and `datagram/` modules.

Tests: `snek prove --check kixel_stream kixel_datagram`, `snek upload --check`,
`just ci`, and real-node TCP/UDP tunnel and refusal tests.

## Hosts

- linux - proves `kixel_stream` and `kixel_datagram` natively

## Required

- [Set up snek and rattle workspace scaffolding with a first proven mir2rs crate](/quest/m3/snek-workspace-setup.md) - provides `snek.toml` and Rattle proving/MIR-upload gates
- [Split and move kixel-00 extensions and draft-lcurley-kixel from moq-dev/moq into kixel-ai/kixel](/quest/m2/extract-kixel-net.md) - moves `kixel-00` (`link`, `push`, `stream`, `datagram`) into `kixel-ai/kixel`

## Related

- [moq-dev/moq#14679](https://github.com/moq-dev/moq/issues/14679) - ports `kixel-00-wip` link control and `Service::MoqPush` to native Rattle upstream (explicitly excludes `Service::Stream` and `Service::Datagram`)
- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - consumes `kixel_stream` and `kixel_datagram` natively
