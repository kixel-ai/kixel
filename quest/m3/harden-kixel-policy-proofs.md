# [S] Strengthen kixel_policy proofs and revoke tunnel scopes when kixel is disabled

## Goal

Fix the fail-open `replace_rules` bug tracked in
[issue #53](https://github.com/kixel-ai/kixel/issues/53) and close the
remaining proof gaps in `rattle/kixel_policy` (and its shared
`rattle/kixel_hash` fingerprint helper) so `kixel_policy`'s AnTT theorems
mechanically prove its actual security invariants rather than only metadata
flags.

Non-goals: rewriting `crates/kixel/src/policy.rs`'s async/lock wrapper (retired
in Wave 2); adding new policy features outside the existing admission and lease
contract.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, audit of PRs `#33`–`#52`):

- **Keep `kixel_policy` in Wave 1 and close its verified proof gaps plus
  [issue #53](https://github.com/kixel-ai/kixel/issues/53).** ✅ `kixel_policy`
  sits directly on the mTLS/JWT admission trust boundary; strengthening its
  proofs makes fail-closed enforcement independent of caller discipline
  (rejected: leaving `#53` reliant on `Snapshot::plan`; leaving `new_rules`,
  `admit_client`, and `certificate` unproven).

Implementation guidance:

1. **Fix [issue #53](https://github.com/kixel-ai/kixel/issues/53) in
   `rattle/kixel_policy/src/engine.rt` and `specs/Lib.antt`:**
   - Compare `lease.directions` in `action()` against the effective directions
     `rules` would actually grant (`disabled()` when `!rules.kixel`, else
     `peer.directions`) so toggling `rules.kixel = false` always revokes active
     leases that held tunnel/push scopes even if the caller left non-empty
     configured scopes on the peer entry.
   - Extend `specs.Sound` so `Action::Renew(_)` proves `rules.kixel == false =>
     Disabled lease.directions`, `peer.root == lease.root`, effective
     `directions == lease.directions`, and `end == wire_expiry(peer.deadline)`.
2. **Close the remaining `kixel_policy` and `kixel_hash` proof gaps:**
   - `engine.rt:new_rules`: normalize `revoked` and `peer.certificates` hashes
     (or validate canonical form) and prove every input revocation and peer
     entry is preserved in `Rules`.
   - `engine.rt:certificate`: prove `Ok(cert)` implies normalized `leaf` and
     `chain` hashes and that a non-empty `chain` starts with `leaf`.
   - `engine.rt:admit_peer`: prove `Ok((id, grant))` came from a matching peer
     in `engine.old.rules.peers`, preserves that peer's scopes/root/tier, and
     advances `engine.next` monotonically so active lease IDs stay unique.
   - `engine.rt:release`: prove every released ID is removed from `active` and
     every non-released ID is retained.
   - `client.rt:client_token` and `project` / `admit_client`: prove
     `setup.kind == 0` when `!attached`, setup-vs-query equality (`Mismatch`),
     and actual path-prefix containment (`below` / `valid_rooted` / `scope`) so
     widening `publish`/`subscribe`/`push`/`listen` fails the proof.
   - `rattle/kixel_hash/src/fingerprint.rt`: strengthen `normalize_hash`'s spec
     beyond output-length/hex-chars to prove hex correspondence with `input`
     (prefix stripping, case folding, separator grouping).
3. **Verify & materialize:**
   - Add a Rust unit test exercising `Policy::replace` with `kixel: false` and
     non-empty peer scopes to confirm the live lease is revoked (and verify the
     test fails if the `engine.rt` guard is removed), and update the existing
     replacement history model expectation (case 11 in
     `crates/kixel/src/policy/test.rs:309-326`) and
     `rattle/kixel_policy/README.md:30` to match the fail-closed rule.
   - Run `just mir`, `just rattle`, `just ci`, `nix build .#kixel --no-link`,
     and native Linux `nix flake check`.

Tests: `just rattle`, `just ci`, `nix build .#kixel --no-link`, and native
Linux `nix flake check`.

## Hosts

- linux - runs `just mir`, `just rattle`, `just ci`, and `nix flake check`
- nix - verifies the Nix build after regenerating `kixel_policy/src/generated/`

## Closes

- [Issue #53](https://github.com/kixel-ai/kixel/issues/53) - revokes tunnel scopes when `kixel` is disabled without relying on caller clearing

## Related

- [Fix control-plane reliability bugs, isolate node reports, and drop pre-v0.1.0 identity migration](/quest/m1/control-reliability-and-report-isolation.md) - also updates `kixel_policy` to reserve `.kixel/` from client/peer subscribe grants
- [Revert Wave 1 kixel_config and kixel_hash Cargo crates until Wave 2 native Rattle](/quest/m1/revert-wave1-config-and-hash-crates.md) - keeps `kixel_hash` as a Rattle-only library shared with `kixel_policy`
- [kixel-ai/snek#994](https://github.com/kixel-ai/snek/issues/994) - upstream shared runtime deduplication
- [kixel-ai/snek#995](https://github.com/kixel-ai/snek/issues/995) - upstream panic/trap default for `rt::must`
