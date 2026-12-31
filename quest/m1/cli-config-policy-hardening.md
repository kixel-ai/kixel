# [M] Harden CLI, config validation, policy admission, and test proofs

## Goal

Make `kixel`'s CLI, configuration, and admission policy fail closed and make
their main bug classes unrepresentable: delete the brittle positional
`expose`/`dial` CLI rewriter in favor of `--expose`/`--dial` flags, parse proxy
endpoints into typed values once in `Cli::resolve()`, reject contradictory
`kixel` configs and clamp far-future certificate expiries instead of failing
open to `None` or dropping scopes, unify `Policy` lease state for atomic
revocation, align `moq-relay/web` feature behavior between tests and release
builds (rejecting `[web]` and `[internal]`), clean up small Nix/release drift,
and prove core policy and config invariants mechanically with property tests.

Non-goals: proxy runtime bounds/lifecycle/UDP fallback fixes (owned by
[proxy-hardening.md](/quest/m1/proxy-hardening.md)); implementing the
`kixel.ai` control client or `Peer::with_fingerprints` (owned by
[control-client.md](/quest/m1/control-client.md)); or adding a web/HTTP relay
listener to `kixel`.

## Plan

Decided 2026-12-31 with the maintainer (`/quest-plan`, read-only bug hunt):

- **Plan CLI, config, policy, and property-test hardening in `m1` and gate
  `v0.1.0` on it.** ✅ Fixes fail-open certificate expiry, silent `dial`/
  `accept` scope drops, CLI argument corruption, and test-vs-release feature
  drift before cutting `v0.1.0` (rejected: shipping `v0.1.0` without gating on
  these fixes; dropping without quests).
- **Drop positional `expose`/`dial` subcommands; keep `--expose` and `--dial`
  flags.** ✅ Deletes `normalize_legacy_commands` and `enum Command` before
  `v0.1.0` freezes the CLI, eliminating flag/positional ambiguity and keeping
  the CLI simple per [VISION.md](/VISION.md) (rejected: keeping single
  subcommands via `usage-rs`; maintaining a custom flag-aware argv rewriter for
  multi-command chaining).
- **Keep `moq-relay/web` disabled in `kixel` and explicitly reject `[web]` and
  `[internal]` in `load_file`.** ✅ Aligns with [VISION.md](/VISION.md) (small
  static binary, no HTTP/WebTransport relay surface) and prevents
  `[dev-dependencies]` `moq-relay/_test` feature unification from hiding
  `[web]`/`[internal]` rejections in release binaries (rejected: enabling
  `moq-relay/web` in production `[dependencies]`).

Implementation guidance:

1. **Clean CLI grammar (`crates/kixel/src/cli.rs`, `main.rs`):**
   - Delete `normalize_legacy_commands`, `enum Command`, `ExposeCommand`, and
     `DialCommand`, keeping repeatable `--expose PATH=TARGET` and
     `--dial BIND=PATH` flags as the sole CLI surface.
   - Add `num_args = 0..=1, require_equals = true` to `--kixel` and
     `--allow-non-loopback` (matching `moq-relay`) so only `--flag` and
     `--flag=BOOL` are accepted and bare flags never consume adjacent tokens.
     Replace `kixel_bool_accepts_detached_and_equals_values` in
     `crates/kixel/src/main.rs` with a test asserting that the detached form
     (`--kixel false`) is rejected.
   - Treat an empty `KIXEL_TOKEN_FILE=""` env var as unset instead of
     overriding `config.toml` with an empty path.
   - Return `Parsed::Run(Cli) | Parsed::Answer(String)` from `Cli::parse`
     instead of calling `std::process::exit(0)` directly so `--help` and
     `--version` are testable in-process and exit handling stays in `main()`.
2. **Typed proxy endpoints and complete upfront validation (`config.rs`,
   `proxy.rs`, `udp.rs`):**
   - Replace stringly-typed `"udp://"` prefix shuffling (`is_udp`, `address`,
     `with_protocol` — including the `trim_start_matches("tcp://")` bug) with a
     typed `ProxyProtocol { Tcp, Udp }` on `ExposeMapping` and `DialMapping`
     parsed once in `Cli::resolve()`.
   - Fail loud during `Cli::resolve()` on unknown schemes (`http://...`), empty
     addresses after schemes (`udp://`), conflicting `protocol` vs. URL scheme
     (with a clear conflict error rather than `"unsupported proxy protocol"`),
     duplicate `(protocol, path)` `expose` entries, and duplicate
     `(protocol, bind)` `dial` entries (exempting ephemeral port `0` so
     multiple port-0 binds and dual TCP+UDP configs like DNS on port 53 remain
     valid).
3. **Fail-closed `kixel` and peer/upstream config resolution (`config.rs`):**
   - Include `endpoint.dial` and `endpoint.accept` in
     `EndpointInput::has_kixel_routing`, detect non-default TOML
     `[kixel.client]` / `[kixel.peer]` limits alongside `--kixel-*` CLI flags,
     and reject `kixel = false` whenever *any* `dial`/`accept`/`push`/`listen`,
     proxy mapping (TCP or UDP), or kixel limit is configured (updating the
     error wording from `"TCP proxies"` to `"TCP/UDP proxies"`).
   - Preserve an explicit `[connect.tls] system_roots = false` when `mesh_ca`
     is configured (`get_or_insert(true)` instead of overwriting with
     `Some(true)`).
   - Reject duplicate `cert_hashes` or duplicate `id` across `[[peer]]` entries
     rather than letting `.find(...)` silently shadow later entries, and
     normalize `endpoint.root = Some("")` consistently between upstreams and
     peers.
4. **Fail-closed `Policy::admit` and atomic lease state (`policy.rs`):**
   - Clamp any far-future `tls.expires` to a safe representable maximum below
     `u64::MAX` ns (leaving a clock-skew margin so `kixel-net`'s peer-side
     `checked_add` cannot overflow) instead of using `.filter(...)` to turn it
     into `grant.expires = None`. This ensures `grant.expires` is never
     silently dropped while still admitting RFC 5280 `99991231235959Z` and
     `rcgen` default-expiry certificates (such as `mesh_files` in
     `integration.rs`).
   - Refuse `request.tls.is_some() && request.event.auth().is_some()` instead
     of returning an untracked `Consumer::fixed(grant)`.
   - Gate client JWT `grant.push` and `grant.listen` consistently on
     `self.kixel`.
   - Unify `Policy` rules and `active` leases under one synchronized state lock
     so `admit` + lease registration is atomic (eliminating the TOCTOU window
     ahead of [control-client.md](/quest/m1/control-client.md)),
     `renew_matching` and `revoke_matching` run in a single lock acquisition
     and return the exact count updated/revoked, and malformed `chain_hash`
     arguments return `Result` instead of being silently swallowed via `.ok()`.
     Remove blanket `#[allow(dead_code)]` where superseded.
5. **Align `moq-relay/web` feature surface (`config.rs`, `main.rs`):**
   - Keep `moq-relay` without `web` in `[dependencies]`, explicitly reject
     both `[web]` and `[internal]` sections in `load_file` (both live behind
     `moq-relay`'s `web` feature, so `cargo test` with dev-dependency `_test`
     feature unification now matches release binaries), cover both rejections
     in tests, and remove `[web.http]` from
     `load_file_covers_wrapper_and_relay_settings`.
6. **Small Nix and release housekeeping (`flake.nix`, `nix/test.nix`,
   `justfile`, `.github/workflows/release.yml`):**
   - Pass `outputHashes` from `flake.nix` into `nix/test.nix` so `kio` hashes
     are defined in one place, and run the `--version` smoke check against
     `RELEASE_TAG` for `macos-aarch64` in `.github/workflows/release.yml`.

Tests and mechanical proofs:

- Add property tests (e.g. `proptest` dev-dependency) proving core invariants
  independently:
  - `Policy::admit`: for arbitrary `Request`/`Policy` states, client JWTs never
    receive `Link::Peer` or `dial`/`accept`; any revoked hash anywhere in
    `tls.chain` is always refused; mTLS + JWT combinations are always refused;
    `kixel == false` never grants `dial`/`accept`/`push`/`listen`; peer grants
    never exceed configured scopes; far-future `tls.expires` is clamped to the
    safe maximum and never promoted to `None`.
  - `Cli::parse` + `Cli::resolve`: raw `--token=...` never echoes the secret;
    non-loopback `--dial` is never accepted without `allow_non_loopback`;
    `kixel = false` never silently drops `dial`/`accept`/`push`/`listen`,
    proxies, or limits; `normalize_hash` and typed proxy-endpoint parsing
    canonicalize valid inputs and reject malformed or conflicting ones.
- Move unit tests from `crates/kixel/src/main.rs` into their owning modules
  (`cli.rs`, `config.rs`, `policy.rs`) and replace raw `std::env::temp_dir()`
  test files with `tempfile::tempdir()`.
- Plus `just check`.

## Related

- [Harden TCP and UDP proxy bounds, lifecycle, and target handling](/quest/m1/proxy-hardening.md) - parallel quest; either order works (if this lands first it introduces the typed proxy mappings before runtime hardening, otherwise it adapts the hardened runtime)
- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - builds live revocations on the unified `Policy` lease state
