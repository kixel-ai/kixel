# Control-plane decisions

The node calls the exports listed in [snek.toml](snek.toml) from its control
adapters. The Rattle modules own the host-independent admission, framing,
retention and lifecycle decisions. Rust retains HTTP, TLS/X.509, filesystem,
clock and relay-handle I/O, then supplies those decisions with parsed inputs.
The repository-wide [Rattle workspace guide](../README.md) covers
materialization and the trust boundary of the generated Rust.

## Proven properties

- `retry_status` refuses HTTP 401 and 403 in both startup and running phases.
- `event_step`, `data_fits` and `line_fits` keep SSE event data and
  unterminated raw lines below the 2 MiB document bound. The host adapter
  performs UTF-8 and JSON decoding.
- `pin_transition` and `pin_allowed` reject revoked leaves and issuers, and
  reject unlisted unexpired leaves. A naturally expired pin is retained only
  for an already live session.
- `admission_gate`, `certificate_active` and `peer_ip_allowed` cover node,
  peer, certificate and private-IP snapshot admission. `is_private_ipv4` and
  `is_private_ipv6` preserve the address family before the host parses a peer
  URL.
- `select_candidate` implements route-probe preference and deterministic
  single-candidate selection. Its contract requires a returned candidate and
  returns zero for an empty or unresolved ambiguous set.
- `startup_transition`, `generation_transition`, `timestamp_millis` and
  `role_slot` cover the lifecycle and zero-cardinality report decisions.

Rattle proves termination and panic freedom for every exported MIR function,
and the AnTT contracts cover the SSE bound, credential refusal, snapshot
admission, candidate selection, lifecycle, report and pin-revocation
conditions above. Rust parity and live-node tests exercise the generated
exports against the existing URL, LAN, report, renewal, stream refusal and
control refusal behavior.
The proof does not cover reqwest, TLS/X.509, filesystem I/O, relay handles, or
the generated `mir2rs` wrappers.
