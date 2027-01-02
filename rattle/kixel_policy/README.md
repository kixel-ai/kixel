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
- Replacement emits one event per tracked lease in order. Renewal requires
  a clear chain and either a listed leaf for the original peer or a known
  TLS expiry at or before the supplied time. Peer deadlines at admission
  and renewal fit in 63 unsigned bits of Unix nanoseconds.
- A successful [client projection](src/client.rt) has no peer link, tier,
  root alias, dial or accept. It preserves both rates and expiry. An
  attachment must supply its own out-of-band token. With `kixel` off,
  both kinds of admission have empty dial, accept, push and listen.
- Both `admit_client` (`NoKixelSubscribe`) and `admit_peer`
  (`PeerSubscribeSafe`) strip subscribe prefixes containing a `.kixel`
  path segment at any position and clear subscribe entirely when the
  root or client request path contains a `.kixel` segment, while leaving
  publish grants intact so uplink JWTs can still publish
  `.kixel/node/<id>`.

These guarantees start at the engine's rule sets, normalized certificate
and decoded query fields. Tests cover construction of those inputs, token
consistency, path projection against `moq_auth::Claims::authorize`, scope
comparison, deadline selection, handle delivery and retirement. In
particular, control clears directional scopes when disabling kixel.
Replacement compares those scopes and the root with the original grant.
It does not revisit publish, subscribe or the kixel flag on its own.

[Rust](../../crates/kixel/src/policy.rs) supplies the authenticated TLS
chain, trims hashes, decodes form fields, verifies the selected JWT,
normalizes paths with moq-auth, converts typed prefixes and clocks, and
owns the lease handles. The [workspace gates](../README.md) check
translation and materialization. The proof ends at MIR.
