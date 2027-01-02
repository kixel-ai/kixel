# Control-plane decisions

The node calls the exports listed in [snek.toml](snek.toml) from its control
adapters. The repository-wide [Rattle workspace guide](../README.md) covers
materialization and the trust boundary of the generated Rust.

## Proven properties

- `retry_status` refuses HTTP 401 and 403 in both startup and running phases.
- `data_fits` and `line_fits` keep SSE data and unterminated raw lines below the
  2 MiB document bound. The host adapter performs UTF-8 and JSON decoding.
- `pin_allowed` rejects revoked leaves and any pin whose issuer intersects the
  revoked set. Unlisted unexpired leaves are rejected by the `listed` branch.
- `certificate_active` and `peer_ip_allowed` are the snapshot admission
  predicates. `is_private_ipv4` and `is_private_ipv6` preserve the address
  family before the host parses a peer URL.
- `select_candidate` implements route-probe preference and deterministic
  single-candidate selection. Ambiguous candidates return zero.

Rattle proves termination and panic freedom for every exported MIR function,
and the AnTT contracts cover the SSE bound, credential refusal, and pin
revocation conditions above. Rust parity tests exercise the generated exports
against the existing URL, LAN, report, renewal, and control refusal behavior.
The proof does not cover reqwest, TLS/X.509, filesystem I/O, relay handles, or
the generated `mir2rs` wrappers.
