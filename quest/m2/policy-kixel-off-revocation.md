# [XS] Enforce fail-closed tunnel revocation in kixel_policy when kixel is disabled

## Goal

Make `rattle/kixel_policy`'s rule-replacement engine fail-closed by proof when
`rules.kixel == false`: replacing policy rules with `kixel: false` must revoke
any active peer lease that still holds nonempty `dial`, `accept`, `push`, or
`listen` scopes even if the incoming `Rules` still carry nonempty configured
directions, without relying on callers such as `Snapshot::plan` to pre-clear
them.

Non-goals: rejecting static configurations that specify both `kixel: false` and
nonempty peer scopes; changing client JWT admission (already proven disabled
when `kixel == false`).

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Normalize effective directions to empty inside
  `rattle/kixel_policy/src/engine.rt::action()` when `rules.kixel == false` and
  extend the `Sound` theorem in `rattle/kixel_policy/specs/Lib.antt`.** ✅ Makes
  the policy engine fail-closed by AnTT proof regardless of caller while
  preserving static config compatibility (rejected: rejecting rule sets that
  combine `kixel: false` with nonempty scopes atomically).

Implementation guidance (cold bugfix — keep simple):

1. **Normalize effective scopes in `rattle/kixel_policy/src/engine.rt`:**
   - Compute effective directions (`if rules.kixel { &peer.directions } else { &disabled() }`)
     in `action()` before comparing against `lease.directions`, so any lease
     holding a tunnel/push scope is unconditionally revoked when `rules.kixel`
     is `false`.
2. **Extend the AnTT proof in `rattle/kixel_policy/specs/Lib.antt` and `proofs/`:**
   - Strengthen `Sound` so `Action::Renew` implies
     `rules.kixel ≡ false → Disabled lease.directions` (in addition to
     `Bounded`, `Clear`, and listed-or-expired).
   - Run `just mir` (`snek prove --write`, `snek rs materialize`, and upload
     when credentials are present) and `just rattle`.
3. **Update existing property test and add focused regression tests in `crates/kixel/src/policy/test.rs`:**
   - Update `replacement_histories_match_live_leases` (`crates/kixel/src/policy/test.rs:309-324`):
     move change `11` (`rules.kixel = false`) into the revoked set and rewrite
     its comment to reflect that policy replacement enforces `kixel: false`
     independently of the caller.
   - Cover `kixel` `true -> false` with identical nonempty peer scopes (must
     revoke without caller sanitization), `true -> false` with empty scopes
     (may renew), `false -> true` with nonempty scopes (revokes old empty-scope
     lease under `Renew`/`Revoke`, later updated to in-place `Action::Update`
     when [live-peer-grants-and-client-metadata.md](/quest/m2/live-peer-grants-and-client-metadata.md)
     lands), stale renewals, and non-control static configs.
   - Verify the refusal/revocation test fails if the `rules.kixel` normalization
     guard is removed.

Tests: `just prove`, `just rattle`, and `just ci`.

## Closes

- [kixel-ai/kixel#53](https://github.com/kixel-ai/kixel/issues/53) - policy replacement relies on callers to clear tunnel scopes when `kixel` is disabled

## Related

- [Use live peer grant updates, client JWT metadata, hidden-publish exclusions, and structured refusal reasons](/quest/m2/live-peer-grants-and-client-metadata.md) - extends `rattle/kixel_policy/src/engine.rt` for in-place peer scope updates while preserving `#53`'s `kixel: false` revocation
- [Toggle kixel services at runtime without rebuilding Relay](/quest/m2/runtime-kixel-toggle.md) - keeps `kixel_policy` fail-closed while removing full `Relay` rebuilds on `kixel` flips
