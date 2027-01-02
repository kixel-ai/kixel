# CLI and config resolution

The node calls the exports in [snek.toml](snek.toml). The [workspace guide](../README.md)
covers materialization and the trust boundary of the Rust translation. Run
`snek prove --tests kixel_config` in the dev shell for native refusal tests.

## Proven on 64-bit MIR

All production functions terminate and never panic. Several entry points have
additional contracts.

- [parse_args](src/cli.rt) scans the original argument bytes before tokenizing.
  Any argument beginning with `--token=` forces the data-free `Token` error.
  Otherwise any `--control-token=` forces `ControlToken`. Neither result has a
  place for the value, even after `--`, help, or a malformed argument.
- [ensure_secure_url](src/url.rt) accepts only the five TLS schemes, with
  neither username nor password and no form name equal to `jwt`.
  [The spec](specs/Lib.antt) scans raw query bytes for the twelve literal
  and percent-encoded spellings at name boundaries. Values are skipped.
- [resolve](src/resolve.rt) preserves the control flag. In a successful
  controlled plan the merged peer, upstream and revocation counts are zero,
  neither input nor the plan has static credentials or mesh TLS, and there
  are no explicit kixel enablement, stats overrides or cluster tier.
- [upstream_token](src/resolve.rt) selects the endpoint file first, then
  the global file, and fails when both are absent.
- [token_root](src/jwt.rt) propagates a claims decoding error and only
  returns the root of a successfully decoded claims object.
- [Mappings::dial](src/proxy.rt) returns only addresses in IPv4 127/8 or
  IPv6 ::1 unless the resolved opt-in is true. An IPv4-mapped IPv6 address
  stays IPv6. The node constructs the listener from the returned bits.

## Host contracts

Rust supplies argv and environment names, converts OS paths and renders
diagnostics and help with the existing usage specification. Keep the
`Flag` declaration order aligned with that specification. The
[CLI parity tests](../../crates/kixel/src/cli/parity.rs) check the correspondence.

Resolution runs in stages to preserve the order of errors around file reads
and key loading. Rust supplies the fields from TOML and relay types,
normalizes URLs with `url::Url` and passes the raw query.
It also parses socket addresses because the pinned Rattle standard library
marks `SocketAddr::from_str` partial. Rattle checks host/port syntax for
non-numeric expose targets and applies bind policy and uniqueness.

Between `token_payload` and `token_root`, Rust deserializes the full
`moq_auth::Claims` schema and passes the result projected onto its root
field. This preserves refusal of malformed grants and unknown fields.
Rattle checks the root against the URL and validates scopes and proxy
paths with the external `kixel_net`. Rust constructs the relay's typed
prefixes and paths from the validated text. Keep the external revision
in [snek.toml](../../snek.toml) aligned with Cargo when bumping MoQ.
[Parity tests](../../crates/kixel/src/config/parity.rs) check both the
revision and the behavior against the Rust types used by admission.
The production proofs do not cover the host codecs, diagnostics, file
operations, node startup or test assertions.
