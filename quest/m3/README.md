# m3: Rattle/snek rewrite — proven cores, native binary, and mir2rs crate publishing

## Goal

Move every piece of Rust in `kixel-ai/kixel` (~23 `.rs` files across
`crates/kixel` and `crates/kixel-test-client`, plus in-flight `m2` additions)
onto proven native [Rattle](https://github.com/kixel-ai/rattle) via
[`snek`](https://github.com/kixel-ai/snek), leaving zero hand-written Rust
application or test code while continuing to publish `kixel-00` to `crates.io`
via `snek`/`mir2rs` and `snek release`.

The rewrite runs in two waves so `m1` (`v0.1.0`) and in-flight `m2` work are
never blocked:

- **Wave 1 (unblocked now):** Stand up `snek.toml` + `rattle/` in
  `kixel-ai/kixel` ([snek-workspace-setup.md](/quest/m3/snek-workspace-setup.md)),
  then rewrite all pure sans-IO logic (`cli`/`config`, `policy`, `control`
  snapshot/dials/SSE/LAN-IP/supervisor/report, and `proxy`/`udp` state
  machines) in parallel proven `.rt` crates wired into `crates/kixel` via
  committed materialized `mir2rs` modules (so stock-runner `v0.1.0` releases
  and offline Nix builds keep working without `snek`), keeping TLS/X.509/CSR
  and async I/O on Rust while proofs and parity bake in. Once
  [extract-kixel-net.md](/quest/m2/extract-kixel-net.md) lands,
  [rattle-kixel-00-stream-datagram.md](/quest/m3/rattle-kixel-00-stream-datagram.md)
  completes the native Rattle port of `kixel-00`'s `1:1` `Service::Stream` and
  `Service::Datagram` modules if upstream has not ported them yet.
- **Wave 2 (gated on upstream `rattle`, `snek`, and `moq-dev/moq`):** Build the
  native Rattle control transport & `kixel-ai/rind` TLS/X.509/CSR driver seam
  ([native-control-transport-and-rind-tls.md](/quest/m3/native-control-transport-and-rind-tls.md)),
  assemble the native Rattle `kixel` node binary
  ([native-kixel-node-binary.md](/quest/m3/native-kixel-node-binary.md)),
  rewrite `kixel-test-client` and cut Nix/OCI/GitHub Releases over to static
  native Rattle / hosted `mir2llvm` binaries
  ([native-test-client-and-packaging.md](/quest/m3/native-test-client-and-packaging.md)),
  and delete all hand-written Rust node/test code (and Wave 1's temporary
  materialized files) while publishing `kixel-00` via pure-Rattle
  `snek release`
  ([retire-rust-and-publish-mir2rs-crates.md](/quest/m3/retire-rust-and-publish-mir2rs-crates.md)).

Non-goals: editing [VISION.md](/VISION.md) or [AGENTS.md](/AGENTS.md) without
maintainer agreement; blocking [m1](/quest/m1/README.md) (`v0.1.0`) or
in-flight [m2](/quest/m2/README.md) quests; pulling OpenSSL C into `kixel`
when `kixel-ai/rind` provides Lean-proven crypto; maintaining a Cargo binary
wrapper crate for `cargo install kixel` after native distribution ships; or
publishing an unconsumed `kixel-core` crate to `crates.io`.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan` and `/quest-review`):

- **Two-wave `m3` rewrite plan (Wave 1 unblocked now, Wave 2 upstream-gated).**
  ✅ Lets proven sans-IO `.rt` cores land and ship via `mir2rs` immediately
  without blocking `m1` `v0.1.0` or in-flight `m2` work, while sequencing the
  full native binary cutover cleanly behind verified `rattle`, `snek`, and
  `moq-dev/moq` runtime prerequisites (rejected: putting Wave 1 into `m2`;
  brainstorming first; dropping).
- **Publish only `kixel-00` to `crates.io` via `snek release` (add a
  `kixel-core` crate later only if a named Rust consumer asks for it), and ship
  the `kixel` executable natively only.** ✅ Matches `kixel`'s distribution
  channels (GitHub Releases, `kixel.ai/install`, OCI `distroless/static`, Nix)
  without maintaining a dead Cargo binary shell or speculative `crates.io`
  semver baggage for internal node CLI/policy code (rejected: keeping a Cargo
  binary crate for `cargo install kixel`; publishing an unconsumed `kixel-core`
  library crate).
- **Keep TLS/X.509/CSR in Rust during Wave 1, then bridge native Rattle `kixel`
  to `kixel-ai/rind` (`rind-rustls`/`rind-rcgen` `staticlib` via `snek`
  `[foreign.hosted]` drivers, zero OpenSSL C) in Wave 2 until pure-Rattle
  TLS 1.3 + X.509 over `rind` crypto primitives lands.** ✅ Dogfoods
  `kixel-ai/rind` (the one repository staying in Rust with Lean-proven
  cryptography), avoids unverified OpenSSL C, and keeps Wave 2 unblocked on
  full pure-Rattle TLS/X.509 while preserving an explicit deletion trigger for
  the driver seam (rejected: OpenSSL C seam; waiting for pure-Rattle TLS 1.3 +
  X.509 before Wave 2; skipping a standalone native Rattle binary).
- **Update [extract-kixel-net.md](/quest/m2/extract-kixel-net.md) and
  [stable-moq-deps.md](/quest/m2/stable-moq-deps.md) in the same plan so
  `kixel-00` `link`/`push` arrives directly as native Rattle + `mir2rs` from
  `moq-dev/moq#14679`, `stream`/`datagram` is owned by
  [rattle-kixel-00-stream-datagram.md](/quest/m3/rattle-kixel-00-stream-datagram.md),
  and `crates.io` publishing uses `snek release`.** ✅ Prevents porting
  `kixel-00` twice while ensuring `1:1` `DIAL` streams/datagrams have an
  explicit Rattle port owner (rejected: leaving `m2` Rust-only and superseding
  later).

### Rust-to-Rattle File Ownership Map

Every `.rs` file in `kixel-ai/kixel` maps to an explicit quest owner:

| Rust files (`crates/`) | Wave 1 `.rt` core (`mir2rs`) | Wave 2 native cutover & deletion |
| --- | --- | --- |
| `kixel/src/{cli,config}.rs`, `cli/test.rs`, `config/test.rs`, `tests/env.rs` | `rattle-cli-config-core.md` (`rattle/kixel_hash`, `rattle/kixel_config`) | `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel/src/policy.rs`, `policy/test.rs` | `rattle-policy-core.md` (`rattle/kixel_policy`) | `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel/src/control.rs`, `control/{api,identity,report,snapshot,lan}.rs`, `control/test*.rs` | `rattle-control-core.md` (`rattle/kixel_control`) | `native-control-transport-and-rind-tls.md` + `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel/src/{proxy,udp}.rs`, `{proxy,udp}/test.rs` | `rattle-proxy-core.md` (`rattle/kixel_proxy`) | `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel/src/{main,test}.rs`, `integration/*.rs` | Wires `mir2rs` cores into `crates/kixel` | `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel-00` `stream/` + `datagram/` (moved in `m2/extract-kixel-net.md`) | `rattle-kixel-00-stream-datagram.md` (`rattle/kixel_stream`, `rattle/kixel_datagram`) | `native-kixel-node-binary.md` → `retire-rust-and-publish-mir2rs-crates.md` |
| `kixel-test-client/src/{main,control}.rs` | Unchanged during Wave 1 | `native-test-client-and-packaging.md` → `retire-rust-and-publish-mir2rs-crates.md` |
