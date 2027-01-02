# CLI and config resolution

The node calls the exports in [snek.toml](snek.toml). The [workspace guide](../README.md)
covers materialization and the trust boundary of the Rust translation. Run
`snek prove --tests kixel_config` in the dev shell for native refusal tests.

## Proven on 64-bit MIR

All production functions terminate and never panic. Four entry points have
additional contracts.

- [parse_args](src/cli.rt) scans the original argument bytes before tokenizing.
  Any argument beginning with `--token=` forces the data-free `Token` error.
  Otherwise any `--control-token=` forces `ControlToken`. Neither result has a
  place for the value, even after `--`, help, or a malformed argument.
- [ensure_secure_url](src/url.rt) accepts only the five TLS schemes, with
  neither username nor password and no decoded name equal to `jwt`.
  [The specs](specs/Lib.antt) compare ASCII byte lists.
- [resolve](src/resolve.rt) preserves the control flag. In a successful
  controlled plan the merged peer, upstream and revocation counts are zero,
  all static credentials and mesh TLS settings are absent, and there are
  no explicit kixel enablement, stats overrides or cluster tier.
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
normalizes URLs with `url::Url` and passes the form-decoded query names.
It also parses socket addresses because the pinned Rattle standard library
marks `SocketAddr::from_str` partial. Rattle checks host/port syntax for
non-numeric expose targets and applies bind policy and uniqueness.

The JWT decoder returns the second segment's unpadded base64url bytes.
Rust deserializes the full `moq_auth::Claims` and takes its root. The pinned
`moq_auth::Prefix` and `moq_net::Path` handle scope syntax and overlap, so
configuration follows the same rules as admission. Tests exercise these
conversions, flag precedence, refusal diagnostics and node startup. The
production proofs do not cover that host code or the test assertions.
