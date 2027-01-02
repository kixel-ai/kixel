# [S] Close remaining kixel_policy and kixel_hash AnTT proof gaps

## Goal

Close the remaining proof gaps in `rattle/kixel_policy` (and its shared
`rattle/kixel_hash` fingerprint helper) beyond the `kixel: false` revocation
fix owned by [policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md),
so `kixel_policy`'s AnTT theorems mechanically prove its actual admission,
normalization, path-containment, and lease-tracking security invariants rather
than only metadata flags.

Non-goals: duplicating the `kixel: false` scope-revocation fix in
[policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)
(`#53`); rewriting `crates/kixel/src/policy.rs`'s async/lock wrapper (retired
in Wave 2); adding new policy features outside the existing admission and lease
contract.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Keep `kixel_policy` in Wave 1 and close its remaining verified proof gaps.**
  ✅ `kixel_policy` sits directly on the mTLS/JWT admission trust boundary;
  strengthening its proofs makes fail-closed enforcement independent of caller
  discipline (rejected: leaving `new_rules`, `admit_client`, `certificate`,
  `admit_peer`, `release`, and `fingerprint.rt` input correspondence unproven).

Implementation guidance:

1. **Close the remaining `kixel_policy` and `kixel_hash` proof gaps:**
   - `engine.rt:new_rules`: normalize `revoked` and `peer.certificates` hashes
     (or validate canonical form) and prove every input revocation and peer
     entry is preserved in `Rules`.
   - `engine.rt:certificate`: prove `Ok(cert)` implies normalized `leaf` and
     `chain` hashes and that a non-empty `chain` starts with `leaf`.
   - `engine.rt:admit_peer`: prove `Ok((id, grant))` came from a matching peer
     in `engine.old.rules.peers`, preserves that peer's scopes/root/tier, and
     advances `engine.next` monotonically so active lease IDs stay unique.
   - `engine.rt:action` / `specs.Sound`: prove `Action::Renew(end)` implies
     `peer.root == lease.root`, effective `directions == lease.directions`, and
     `end == wire_expiry(peer.deadline)` (building on
     [policy-kixel-off-revocation.md](/quest/m2/policy-kixel-off-revocation.md)).
   - `engine.rt:release`: prove every released ID is removed from `active` and
     every non-released ID is retained.
   - `client.rt:client_token` and `project` / `admit_client`: prove
     `setup.kind == 0` when `!attached`, setup-vs-query equality (`Mismatch`),
     and actual path-prefix containment (`below` / `valid_rooted` / `scope`) so
     widening `publish`/`subscribe`/`push`/`listen` fails the proof.
   - `rattle/kixel_hash/src/fingerprint.rt`: strengthen `normalize_hash`'s spec
     beyond output-length/hex-chars to prove hex correspondence with `input`
     (prefix stripping, case folding, separator grouping).
2. **Verify & materialize:**
   - Add focused regression tests confirming `new_rules` canonicalizes
     unnormalized hashes and every strengthened guard refuses invalid inputs.
   - Run `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`,
     and native Linux `nix flake check`.

Tests: `just rattle`, `just ci`, `nix build .#kixel --no-link`, and native
Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies the Nix build after regenerating `kixel_policy/src/generated/`

## Related

- [Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled](/quest/m2/policy-kixel-off-revocation.md) - owns `#53` (`kixel: false` effective-direction normalization and `Sound` theorem extension)
- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - extends `kixel_policy` for in-place peer scope updates and `Reconnect` drain
- [Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - also updates `kixel_policy` to reserve `.kixel/` from client/peer subscribe grants
- [Revert Wave 1 kixel_config and kixel_hash Cargo crates until Wave 2 native Rattle](/quest/m1/revert-wave1-config-and-hash-crates.md) - keeps `kixel_hash` as a Rattle-only library shared with `kixel_policy`
- [kixel-ai/snek#994](https://github.com/kixel-ai/snek/issues/994) - upstream shared runtime deduplication
- [kixel-ai/snek#995](https://github.com/kixel-ai/snek/issues/995) - upstream panic/trap default for `rt::must`
