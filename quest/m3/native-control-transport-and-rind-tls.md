# [M] Build native Rattle control transport, state store, and rind TLS/X.509/CSR seam

## Goal

Replace `crates/kixel`'s Rust control-plane I/O and PKI stack (`reqwest`,
`rcgen`, `x509-parser`, `rustls`, `tempfile`, `time`) with a native Rattle
control I/O crate (`rattle/kixel_control_io`) backed by Rattle `std`
sockets/filesystem APIs and a minimal, audited `[foreign.hosted]` Rust
`staticlib` driver over [`kixel-ai/rind`](https://github.com/kixel-ai/rind)
(`rind-rustls` + `rind-rcgen`, zero OpenSSL C), covering:

- bounded HTTP/1.1 + HTTPS + loopback-HTTP client (`POST .../csr`, streaming
  `GET .../stream` SSE with `50 s` stall timeout and `2 MiB` document limit,
  no redirects, bearer auth);
- ECDSA/Ed25519 keypair generation, PKCS#10 CSR signing, and strict signed-leaf
  verification (public-key match, exact IP SAN, SHA-256 fingerprint match,
  RFC 3339 `expiresAt` match, and both `WebPkiClientVerifier` and
  `WebPkiServerVerifier` checks against `mesh_ca`);
- private `0700`/`0600` state-directory management (`flock` exclusive lock,
  atomic staging + `fsync` + `rename` + directory `fsync`, PEM-addressed
  identity durability matching PR #42); and
- `inotify` (Linux) / `kqueue` `EVFILT_VNODE` (macOS) watch hooks for live
  `leaf.pem` / `ca.pem` hot-reload.

Non-goals: introducing OpenSSL C FFI; wiring the full `kixel` relay/proxy
executable (handled by
[native-kixel-node-binary.md](/quest/m3/native-kixel-node-binary.md)); or
implementing pure-Rattle TLS 1.3 + X.509 ASN.1 parsers here (file a follow-up
deletion trigger to retire the `rind-rustls`/`rind-rcgen` staticlib driver once
pure-Rattle TLS 1.3 + X.509 over `rind` crypto primitives exists).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Bridge native Rattle `kixel` TLS/X.509/CSR to `kixel-ai/rind` via a thin
  `[foreign.hosted]` `staticlib` driver (zero OpenSSL C) until pure-Rattle
  TLS 1.3 + X.509 over `rind` crypto primitives lands.** ✅ Keeps all
  cryptography on Lean-proven `kixel-ai/rind`, avoids unverified OpenSSL C, and
  avoids blocking the native binary cutover on a full pure-Rattle TLS/X.509
  rewrite (rejected: OpenSSL C seam; waiting for pure-Rattle TLS/X.509 before
  Wave 2).

Implementation guidance:

1. **Minimal audited `rind` crypto/TLS/CSR seam (`rattle/kixel_tls_rind/`):**
   - Expose narrow non-socket, non-blocking C-ABI operations over `rind` +
     `rind-rustls` + `rind-rcgen` (`keygen`, `sign_csr`, `verify_mesh_leaf`,
     `cert_fingerprints`, `tls_client_session` / `tls_server_session`
     feed/drain/read/write/peer-chain, and JWK/JWT verification via
     `rind-jsonwebtoken` if not yet covered by upstream `moq_auth`).
   - **Public CA trust roots per platform (for `https://` control panel and
     upstream links):**
     - On Linux: read `SSL_CERT_FILE` / `SSL_CERT_DIR` / standard system CA
       bundles (`/etc/ssl/certs/ca-certificates.crt`,
       `/etc/ssl/certs/ca-bundle.crt`, `/etc/pki/tls/certs/ca-bundle.crt`) in
       Rattle `std::fs` ahead of Landlock confinement and pass the PEM bytes
       into `kixel_tls_rind` (so the driver opens no files on Linux and honors
       Nix's `SSL_CERT_FILE`).
     - On macOS (`aarch64-darwin`): verify public server certificates via
       `rustls-platform-verifier` (`Security.framework`) inside
       `kixel_tls_rind`, because macOS has no system PEM bundle file; scope
       this read-only OS trust-store access explicitly in `imports.axioms`.
   - Declare exact `imports.axioms` (no sockets, no write/arbitrary file opens,
     bounded output buffers, constant-time/zeroized keys via `rind`) and
     configure `[foreign.hosted]` in `snek.toml` so `snek` builds and links it
     cleanly on `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.
2. **Native Rattle control state machines, HTTP/1.1 + SSE client, and durable
   state store (`rattle/kixel_control/` & `rattle/kixel_control_io/`):**
   - Implement the proven sans-IO control logic directly in native Rattle (not
     via a throwaway Wave 1 `mir2rs` Rust adapter, per the 2027-01-02 audit
     decision): strict control URL validation, bounded SSE framing
     (`MAX_DOCUMENT = 2 MiB`), `Phase::{Startup, Running}` retry policy
     (`401`/`403` never retried), `Snapshot::plan` + `Dials::apply` (retaining
     naturally expired leaf pins for live sessions while immediately dropping
     revoked leaves/issuers and withdrawn unexpired leaves), private LAN IP
     selection (matching
     [event-driven-lan-selection-and-renewal.md](/quest/m2/event-driven-lan-selection-and-renewal.md):
     default-route selection, fallback local-bridge exclusion, strict startup,
     and sticky `(ip, interface)` renewal on later ambiguity), generation-drain
     lifecycle, and zero-cardinality `.kixel/node/<id>` report aggregation —
     proving the bounded SSE, 401/403 non-retry, private-IP/bridge/sticky-renewal,
     and pin-revocation invariants in AnTT.
   - Implement bounded HTTP/1.1 request/response framing (or adopt
     `kixel-ai/snek#953`'s shared native-Rattle HTTP/1.1 client if ready) over
     Rattle `std::net::TcpStream` + `kixel_tls_rind`, feeding chunks directly
     into the proven SSE framer and `Phase`/`Feed` state machines.
   - Implement private state-directory open (`0700` dir, `0600` lock file with
     non-blocking `flock`), CSPRNG temporary staging (`getrandom`), `fsync` +
     atomic `rename` + parent-dir `fsync`, and `leaf.pem`/`ca.pem` reload
     notifications.
   - **Backward compatibility with shipped Rust `v0.1.x` state directories:**
     preserve the exact `$XDG_STATE_HOME/kixel/<base64url(SHA-256(control_url))>`
     directory path and exact file formats (`key.pem`, `leaf.pem`, `ca.pem`,
     `snapshot.json`, PEM-addressed `identity-<sha256>.json`, and `lock`) so
     upgrading an offline `v0.1.x` node to the native Rattle binary boots
     cleanly from its cached verified state.
3. **Verification (proven vs. tested):**
   - **Proven (64-bit Rattle MIR, conditional on `kixel_tls_rind` axioms):**
     `kixel_control_io` proves panic freedom, bounded HTTP/SSE buffers, and
     explicit `Allows.antt` syscall confinement.
   - **Tested:** end-to-end tests against a local HTTPS + loopback-HTTP mock
     control server verifying enrollment, CA rotation rejoin, SAN/key/expiry/
     fingerprint refusal (confirming each refusal test fails if its guard is
     removed), 401/403 non-retry, system-root verification (honoring
     `SSL_CERT_FILE` on Linux and system trust store on macOS, plus rejecting
     untrusted certs), cross-binary offline restart on a state directory
     written by the Rust `kixel` binary, lock contention rejection, and secret
     non-leakage across `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin`.

Tests: `snek prove --check kixel_control_io` and native hosted integration
tests on Linux (`x86_64`, `aarch64`) and macOS (`aarch64`).

## Hosts

- linux - exercises `x86_64` and `aarch64` hosted builds, `flock`, and `inotify`
- macos - exercises `aarch64-darwin` hosted builds, `flock`, and `kqueue`

## Waiting

- kixel-ai/snek: [kixel-ai/snek#869](https://github.com/kixel-ai/snek/issues/869) (`[foreign.hosted]` Rust `staticlib` driver linking + CPU features) and [kixel-ai/snek#955](https://github.com/kixel-ai/snek/issues/955) (hosted Linux/macOS networking, `flock`, `chmod`/`fchmod`, `getrandom`, `inotify`/`kqueue` parity). Check: `snek` builds and runs a hosted `mir2llvm` binary with a `[foreign.hosted]` Rust `staticlib` driver and non-blocking TCP + `flock` + `getrandom` on Linux (`x86_64`, `aarch64`) and macOS (`aarch64`).
- kixel-ai/rattle: [kixel-ai/rattle#245](https://github.com/kixel-ai/rattle/issues/245) (confined dirfd-relative `std::fs` / `flock` / dir `fsync`) and [kixel-ai/rattle#252](https://github.com/kixel-ai/rattle/issues/252) (macOS `kqueue`/`EVFILT_VNODE` networking primitives). Check: `rattle` stdlib exposes confined `Directory`/`flock`/`sync` and macOS `kqueue` event/watch primitives.

## Related

- [kixel-ai/snek#953](https://github.com/kixel-ai/snek/issues/953) - shared native-Rattle HTTP/1.1 client library (adopt if ready instead of local HTTP/1.1 framing)
