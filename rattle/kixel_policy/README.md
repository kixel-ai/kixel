# Admission and live peer leases

The node owns one `PolicyEngine` under the admission lock. Each peer gets
one lease ID. Apply every event from `replace_rules` in order, then
`release` revoked and disconnected IDs before unlocking. A producer
update can synchronously disconnect this lease or a later one. Client
grants are fixed and have no lease ID.

[AnTT](specs/Lib.antt) checks the following contracts on 64-bit MIR.

- [Fingerprint normalization](../kixel_hash/specs/Lib.antt) relates every
  successful digest to its input after optional case-insensitive `SHA256:`
  removal. It checks separator grouping, preserves the order of all digits,
  folds uppercase hex and yields exactly 64 lowercase hex bytes.
- `new_rules` normalizes every pin and revocation before set insertion.
  An invalid hash rejects the whole input. The proof relates each compiled
  peer to the configured peer in the same position, including its scopes
  and maximum certificate deadline. `certificate` preserves expiry and
  normalizes the supplied leaf and chain in order. A nonempty chain must
  start with that leaf.
- A successful [peer admission](src/engine.rt) has no attached or setup
  token and no decoded field named `jwt`, including an empty value. The
  normalized leaf and every chain entry are outside the revocation set.
  The first peer pinning the leaf supplies the root, publish and filtered
  subscribe scopes and effective directions. The grant uses the configured
  tier and the peer deadline, falling back to TLS expiry if absent.
  Admission appends the checked certificate, path and grant state under
  the old counter and increments it exactly once. The counter starts at
  zero with no leases. A refusal leaves the engine unchanged.
- Replacement emits one event per tracked lease in order. Updating a
  live peer lease in place (`Action::Update(Grant)`) requires a clear
  chain, an unchanged `peer.root`, either a listed leaf for the original
  peer or a known TLS expiry at or before the supplied time, the peer's
  deadline clamped to 63 unsigned bits of Unix nanoseconds, and (when `kixel`
  is off) empty tunnel/push directions on both the tracked lease and the
  updated grant. Every updated grant matches the peer's effective `publish`,
  `subscribe` (with `.kixel` stripped), `directions` and `tier`. Any violation
  emits `Action::Revoke`. Replacement preserves lease IDs and writes the
  updated directions back for the next replacement. Release filters out
  exactly the supplied IDs, retaining the other leases in order. Neither
  operation changes the counter.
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
- On Connect, a supplied setup token must be out-of-band and agree with
  the sole nonempty query token if present. Without setup, precisely one
  query token supplies the result. Refreshes use only the attachment.
- Client publish, subscribe, push and listen grants match the intersection
  of their prefixes with the requested subtree after rebasing and filtering.
  Matching respects escaped slashes and segment boundaries. Rooted joins
  enforce the byte, segment and escape rules, even for disabled directions.
  Publish cannot become global by crossing an implicit hidden segment.

These guarantees start at trimmed fingerprint bytes, decoded query values
and normalized paths. Tests compare projection with `moq_auth::Claims::authorize`
and exercise live grant updates, refusal, revocation and handle delivery.

[Rust](../../crates/kixel/src/policy.rs) supplies the authenticated TLS
chain, trims hashes, decodes form fields, verifies the selected JWT,
normalizes paths with moq-auth, stamps `jti` metadata and client
`publish.exclude_hidden`, maps structured refusal reasons, converts typed
prefixes and clocks, and owns the lease handles. The
[workspace gates](../README.md) check translation and materialization.
The proof ends at MIR.
