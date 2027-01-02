# Admission and live peer leases

The node owns one `PolicyEngine` under the admission lock. Each peer gets
one lease ID. Apply every event from `replace_rules` in order, then
`release` revoked and disconnected IDs before unlocking. A producer
update can synchronously disconnect this lease or a later one. Client
grants are fixed and have no lease ID.

[AnTT](specs/Lib.antt) checks the following contracts on 64-bit MIR.

- A successful [peer admission](src/engine.rt) has no attached or setup
  token and no decoded field named `jwt`, including an empty value. The
  normalized leaf and every chain entry are outside the revocation set.
  Admission appends the checked certificate under the returned ID.
- Replacement emits one event per tracked lease in order. Updating a
  live peer lease in place (`Action::Update(Grant)`) requires a clear
  chain, an unchanged `peer.root`, either a listed leaf for the original
  peer or a known TLS expiry at or before the supplied time, a bounded
  grant expiry (63 unsigned bits of Unix nanoseconds), and (when `kixel`
  is off) empty tunnel/push directions on both the tracked lease and the
  updated grant. Every updated grant matches the peer's effective `publish`,
  `subscribe` (with `.kixel` stripped), `directions` and `tier`. Any violation
  emits `Action::Revoke`.
- A successful [client projection](src/client.rt) has no peer link, tier,
  root alias, dial or accept. It preserves both rates and expiry and strips
  `.kixel` subscribe scopes. An attachment must supply its own out-of-band
  token. With `kixel` off, both kinds of admission have empty dial, accept,
  push and listen.
- Both `admit_client` (`NoKixelSubscribe`) and `admit_peer` /
  `replace_rules` (`PeerSubscribeSafe`) strip subscribe prefixes
  containing a `.kixel` path segment at any position and clear subscribe
  entirely when the root or request path (when root is omitted) contains
  a `.kixel` segment, while leaving publish grants intact so uplink JWTs
  can still publish `.kixel/node/<id>`.

These guarantees start at the engine's rule sets, normalized certificate
and decoded query fields. Tests cover construction of those inputs, token
consistency, path projection against `moq_auth::Claims::authorize`, live
scope/root/`kixel` transitions, deadline selection, handle delivery and
retirement. Tests also check that `has_hidden` prevents rebasing a publish
prefix across unnamed dot-prefixed segments in the connect path.

[Rust](../../crates/kixel/src/policy.rs) supplies the authenticated TLS
chain, trims hashes, decodes form fields, verifies the selected JWT,
normalizes paths with moq-auth, stamps `jti` metadata and client
`publish.exclude_hidden`, maps structured refusal reasons, converts typed
prefixes and clocks, and owns the lease handles. The
[workspace gates](../README.md) check translation and materialization.
The proof ends at MIR.
