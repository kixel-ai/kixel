# [M] Rewrite kixel-test-client in native Rattle and cut Nix, OCI, and releases over

## Goal

Rewrite `crates/kixel-test-client` (`main.rs` and `control.rs`: JWK/JWT
`prepare`, QUIC+TLS MoQ pub/sub `run`, and mock HTTP/SSE + CSR-signing
`control` panel) into native Rattle (`rattle/kixel_test_client`), switch
`flake.nix` and `nix/test.nix` onto native Rattle builds for both `kixel` and
`kixel-test-client` (keeping `nix/nixos.nix` and `nix/guards.nix` green under
real QUIC+TLS KVM tests), and cut `.github/workflows/release.yml` over to
native Rattle / static hosted `mir2llvm` builds for `linux-x86_64`,
`linux-aarch64`, and `macos-aarch64` plus `gcr.io/distroless/static` OCI images
and P-256 signed checksums.

Non-goals: deleting `crates/kixel` / `Cargo.toml` yet (done cleanly in
[retire-rust-and-publish-mir2rs-crates.md](/quest/m3/retire-rust-and-publish-mir2rs-crates.md)
once all Nix, OCI, and release pipelines run on the native Rattle binaries); or
changing the `services.kixel` NixOS module schema.

## Plan

1. **Rewrite `kixel-test-client` in native Rattle (`rattle/kixel_test_client/`):**
   - Port `prepare PUBLIC.JWK TOKEN.JWT` (EdDSA JWK generation + scoped MoQ JWT
     signing via `kixel_tls_rind` / `moq_auth`).
   - Port `run TOKEN.JWT CA.PEM` (MoQ QUIC+TLS client trusting the VM test
     CA cert, matching [kixel-ai/kixel#41](https://github.com/kixel-ai/kixel/pull/41),
     publishing and subscribing a verified group/frame).
   - Port `control ADDR TOKEN PUBLIC.JWK` (minimal native-Rattle HTTP/1.1
     server with Bearer middleware, `POST .../csr` signed via `kixel_tls_rind`,
     and `GET .../stream` SSE snapshot + keepalive).
2. **Switch `flake.nix` and `nix/test.nix` to native Rattle builds:**
   - Replace `buildRustPackage` in `flake.nix` (`packages.kixel`) and
     `nix/test.nix` (`testClient`) with `snek`'s `buildRattlePackage`
     ([kixel-ai/snek#956](https://github.com/kixel-ai/snek/issues/956)) or an
     offline-reproducible Nix derivation building `rattle/kixel_bin` and
     `rattle/kixel_test_client` for `x86_64-linux` (static), `aarch64-linux`
     (static musl), and `aarch64-darwin`.
   - Update `flake.nix`'s `fileset` to track `snek.toml`, `rattle/`, and the
     isolated `rattle/kixel_tls_rind/` driver (vendoring its transitive Rust
     dependencies offline via `importCargoLock` / `fetchCargoVendor` scoped to
     `rattle/kixel_tls_rind/Cargo.lock` so Nix builds remain 100% offline once
     the root `Cargo.lock` is retired).
   - Verify `nix/nixos.nix` keeps `AF_NETLINK` allowed when
     `services.kixel.control != null` (added in
     [PR #42](https://github.com/kixel-ai/kixel/pull/42)) and extend
     `nix/test.nix` to cover an explicit private `cluster_listen` in the NixOS
     VM check alongside its wildcard `0.0.0.0:4445` enrollment.
   - Run `nix build .#kixel --no-link` and native Linux `nix flake check`
     (`nixos`, `nixos-control`, `nixos-guards`), verifying secret non-leakage,
     `0700`/`0600` state dir permissions, offline cached restart, HTTP 401
     refusal, wildcard `AF_NETLINK` enrollment, and real QUIC+TLS pub/sub fail
     when cert trust is broken.
3. **Switch `.github/workflows/release.yml` to native Rattle / static hosted `mir2llvm`:**
   - Replace `cargo build --target ...` in `release.yml` with `snek` native /
     static hosted `mir2llvm` builds for `linux-x86_64` (static),
     `linux-aarch64` (static musl via
     [kixel-ai/snek#971](https://github.com/kixel-ai/snek/issues/971)), and
     `macos-aarch64`.
   - Preserve every release gate in `release.yml`: `file` + `ldd` static check
     on both Linux targets, `--version` tag parity check, P-256 signature
     generation and offline verification (`scripts/release-sign.sh` /
     `release-verify.sh`), and `gcr.io/distroless/static-debian13:nonroot`
     multi-arch (`linux/amd64`, `linux/arm64`) OCI image smoke tests.

Tests: `snek prove --check kixel_test_client`, `nix build .#kixel --no-link`,
native Linux `nix flake check`, static `file`/`ldd` verification on `linux-x86_64`
and `linux-aarch64`, macOS `aarch64` binary smoke test, and
`./scripts/test-release-sign.sh`.

## Hosts

- linux - builds static `x86_64`/`aarch64` binaries and runs KVM `nix flake check`
- macos - builds and smoke-tests `aarch64-darwin` native `kixel` binary
- nix - verifies `flake.nix` and `nix/test.nix`

## Required

- [Assemble native Rattle kixel node binary on native MoQ and kixel-00 runtime](/quest/m3/native-kixel-node-binary.md) - provides the native Rattle `kixel` executable

## Waiting

- kixel-ai/snek: [kixel-ai/snek#971](https://github.com/kixel-ai/snek/issues/971) (static musl Linux linking for hosted `mir2llvm` executables including `[foreign.hosted]` `rind` archives) and [kixel-ai/snek#956](https://github.com/kixel-ai/snek/issues/956) (`buildRattlePackage` Nix flake helpers). Check: `snek` produces statically linked `linux-x86_64` and `linux-aarch64` binaries passing `file`/`ldd` static checks and building reproducibly inside Nix.
