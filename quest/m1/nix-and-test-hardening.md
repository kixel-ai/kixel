# [S] Exercise QUIC/TLS in NixOS VM check, clean Nix leftovers, and modularize integration tests

## Goal

Make the NixOS VM service check exercise real QUIC+TLS MoQ traffic on `:4443`
instead of plaintext TCP on `:4444`, remove dead build/check inputs from
`flake.nix` and unused/deprecated cruft from `crates/kixel-test-client`,
replace deprecated upstream `group.finish()` calls across the workspace, and
split the monolithic `crates/kixel/src/integration.rs` file into focused
modules with deduplicated proxy harnesses and deterministic waits.

Non-goals: redesigning `nix/nixos.nix` options (owned by
[nixos-control.md](/quest/m1/nixos-control.md)); changing `kixel` production
runtime behavior; or adding KVM runners to GitHub Actions.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, audit follow-up):

- **Scope one Nix and test hardening quest covering QUIC+TLS VM coverage, dead
  `flake.nix`/`kixel-test-client` cleanup, and `integration.rs`
  modularization.** ✅ Fixes the gap where the NixOS check never actually tests
  QUIC or TLS, strips dead Nix/Cargo inputs, and breaks up the monolithic
  integration test file before `node-stats-upstream` and future quests add
  more suites (rejected: skipping `integration.rs`; dropping
  `kixel-test-client` to a port smoke test; leaving as-is).

Implementation guidance:

1. **Remove dead `flake.nix` inputs (`flake.nix`):**
   - Remove dead `nativeCheckInputs = [ pkgs.cacert ]` and `preCheck` (unused
     since `doCheck = false` was set in PR #19) and unused
     `nativeBuildInputs = [ pkgs.pkg-config ]` (no crate in `Cargo.lock` uses
     `pkg-config`).
2. **Exercise real QUIC+TLS in `nix/test.nix` and clean up
   `crates/kixel-test-client`:**
   - Issue a test CA certificate and a separate server leaf certificate in
     `nix/test.nix` with `basicConstraints=critical,CA:FALSE` and
     `subjectAltName=DNS:localhost,IP:127.0.0.1` (avoiding self-signed
     `CA:TRUE` end-entity rejection by `rustls`/`webpki`), remove the
     plaintext `[listen.tcp] tls = false` listener on `:4444`, and wait on
     QUIC `:4443` directly.
   - Update `crates/kixel-test-client` to trust the test CA cert (passed as a
     CLI arg) and publish/subscribe over real QUIC+TLS
     (`https://localhost:4443/demo` or `moql://localhost:4443/demo`).
   - Remove the unused `serde_json = "1"` dependency from
     `crates/kixel-test-client/Cargo.toml`, drop the hardcoded `"moq-lite-07"`
     version pin if `moq-tokio`'s default protocol version list negotiates
     cleanly, and replace deprecated `#[allow(deprecated)] group.finish()` calls
     with the current upstream `moq-net` group-close API across both
     `crates/kixel-test-client` and `crates/kixel`.
3. **Modularize `crates/kixel/src/integration.rs` and tighten waits:**
   - Split `crates/kixel/src/integration.rs` into focused submodules under
     `crates/kixel/src/integration/` (`mod.rs` shared fixtures + `cache.rs`,
     `anycast.rs`, `proxy.rs`) and factor out the repeated 2-node and 3-node
     mTLS/relay-hop setup duplicated across the TCP and UDP proxy e2e tests.
   - Replace wall-clock `tokio::time::sleep` / fixed-duration negative waits in
     `crates/kixel/src/integration/` and `crates/kixel/src/udp/test.rs` with
     deterministic readiness/completion signals or simulated clocks where
     feasible, keeping any unavoidable negative-assertion bound minimal and
     explicitly justified.
   - Bound QUIC worker threads in test fixtures (e.g. `runtime.workers = "shared"`
     in `integration/` and `control/test.rs` helpers) so parallel `cargo test`
     on high-core Linux hosts does not spawn `N_cores` QUIC worker threads per
     test node and fail with `Resource temporarily unavailable (os error 11)`.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check` (verifying real QUIC+TLS pub/sub in the VM and that removing
the cert trust or breaking TLS fails the VM check).

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test
- nix - verifies `flake.nix` and `nix/test.nix`

## Related

- [Simplify services.kixel NixOS module and support control enrollment](/quest/m1/nixos-control.md) - shares `nix/test.nix` and `crates/kixel-test-client`
