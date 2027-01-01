# [M] Rewrite CLI and config resolution into proven Rattle crate kixel_config

## Goal

Move all pure CLI parsing, secret-leak refusal, TOML/config validation, URL
checking, JWT payload root extraction, and proxy-mapping resolution from
`crates/kixel/src/cli.rs` and `crates/kixel/src/config.rs` into a proven
`#![never_panics]` `#![total]` Rattle crate (`rattle/kixel_config`), wire
`crates/kixel/src/{cli,config}.rs` onto its `mir2rs` output, and delete the
replaced hand-written Rust logic while preserving 100% behavioral parity across
`cli/test.rs`, `config/test.rs`, and `tests/env.rs`.

Non-goals: replacing `moq_relay::Config` or `moq_tokio::listen::Bind` host
types (the thin Rust adapter constructs those from `kixel_config`'s validated
plan until Wave 2); or adding new CLI flags or config fields.

## Plan

1. **Design modular pure Rattle modules (`rattle/kixel_config/src/`):**
   - `cli.rt`: argument tokenizer/parser matching `crates/kixel/src/cli.rs`
     (all long flags, `--file` alias for `--config`, repeatable flags,
     `--kixel[=BOOL]` / `--allow-non-loopback[=BOOL]`, `--help`/`--version`,
     `KIXEL_*` unknown-env allowlist `KIXEL_TOKEN_FILE` / `KIXEL_CONTROL_TOKEN` /
     `KIXEL_INSTALL_DIR`, and fail-first credential-redaction refusal for
     `--token=...` and `--control-token=...` so secrets never leak into parser
     diagnostics).
   - `url.rt` & `jwt.rt`: TLS-only peer/upstream URL validator (`https`,
     `moqt`, `moql`, `wss`, `tls`; percent-decoding query parameter names
     matching `url::form_urlencoded::parse` before rejecting `jwt` query params
     such as `?%6Awt=TOKEN`, and rejecting userinfo credentials) and base64url
     JWT payload `root` extractor (`token_root`).
   - `proxy.rt`: `--expose` (`PATH=[udp://|tcp://]HOST:PORT`) and `--dial`
     (`[udp://|tcp://]ADDR=PATH`) parser/validator enforcing non-empty paths,
     no duplicate `(protocol, path)` or nonzero `(protocol, bind)`, valid
     `HOST:PORT` syntax, and loopback-only dial binds unless
     `allow_non_loopback == true`.
   - `resolve.rt`: complete config resolution and conflict checker combining
     CLI flags and parsed TOML fields — enforcing `--control` mutual exclusion
     (peers, upstreams, credentials, mesh TLS, revocations, `kixel.enabled`,
     `stats`, `cluster.tier`), forbidden relay tables (`[auth]`, `[web]`,
     `[internal]`, `[listen.tls] root`, `cluster.{connect,token,api,lan}`),
     duplicate peer IDs / cert hashes, `kixel.enabled` inference and refusal,
     and public/cluster TLS completeness.
   - Reuse `rattle/kixel_hash` for SHA-256 hash normalization and consume
     `rattle/kixel_net` (or `moq_auth` prefix validation once imported via
     `snek.toml` `[external]`) so prefix semantics never diverge.
2. **Prove core invariants in AnTT (`rattle/kixel_config/specs/`, `proofs/`):**
   - `#![never_panics]` and `#![total]` on every parser and resolver entry point.
   - Prove that `--token=...` / `--control-token=...` never echoes its value in
     any error output.
   - Prove that a resolved config with `control == true` never carries static
     peers, upstreams, credentials, or revocations, and that `allow_non_loopback == false`
     never produces a non-loopback `DialMapping`.
   - Prove that `ensure_secure_url` never admits plaintext schemes, inline
     `jwt` query parameters, or userinfo credentials.
3. **Cut `crates/kixel/src/{cli,config}.rs` over to thin Rust shells over `mir2rs`:**
   - Replace hand-written parsing/validation in `cli.rs` and `config.rs` with
     calls into `kixel_config`'s `mir2rs` API (keeping only filesystem reads
     and `moq_relay::Config` / `toml::Table` host assembly in Rust until Wave 2;
     retire the `usage-rs` dependency if `cli.rt` covers help/version/flags
     cleanly).
   - Keep `cli/test.rs`, `config/test.rs`, and `tests/env.rs` passing unchanged,
     add a refusal test for percent-encoded query names
     (`https://relay.example/?%6Awt=TOKEN`), run `snek prove --write` +
     `snek upload` + `snek rs materialize`, and add native Rattle `#[test]`
     cases covering every refusal guard.

Tests: `snek prove --check kixel_config`, `snek upload --check`, `just ci`, and
verify refusal tests fail if their Rattle guards are removed.

## Required

- [Set up snek and rattle workspace scaffolding with a first proven mir2rs crate](/quest/m3/snek-workspace-setup.md) - provides `snek.toml`, `rattle/kixel_hash`, and `mir2rs` build wiring

## Related

- [kixel-ai/snek#957](https://github.com/kixel-ai/snek/issues/957) - shared TOML/JSON/CLI crates in the `snek` ecosystem that `kixel_config` can adopt once available
- [Support headless mesh and proxy-only mode without a public client listener](/quest/m2/headless-proxy-mode.md) - adjusts public-listener TLS requirements in config resolution
