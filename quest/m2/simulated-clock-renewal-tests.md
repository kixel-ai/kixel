# [S] Remove real-clock 10 s certificate races from control renewal tests

## Goal

Eliminate the wall-clock certificate expiry race in
`crates/kixel/src/control/test.rs`
(`renewal_refusals_preserve_traffic_until_a_verified_revocation`,
`ongoing_refusals_never_extend_the_last_grant`, and any sibling short-lived
certificate renewal tests) so renewal refusal, backoff, and expiry enforcement
run deterministically via an explicit test renewal/expiry trigger with
host-time TLS instead of racing a real 10 s certificate (`WAIT`) against Tokio
wall-clock timers on saturated hosts.

Non-goals: merely extending the real-time certificate lifetime, raising
timeouts, or adding retries as a standalone workaround without an explicit
renewal/expiry trigger (all of which only move the race); weakening real-node
mTLS or revocation assertions.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`):

- **Fix the root cause as a simple cold bugfix: drive renewal scheduling and
  certificate expiry verification deterministically instead of racing a real
  10 s clock.** ✅ Eliminates saturated-host test flakes permanently while
  keeping every real-node traffic and revocation guarantee intact (rejected:
  merely lengthening the 10 s certificate lifetime or retrying failed tests
  without a deterministic renewal/expiry trigger).

Implementation guidance (cold bugfix — keep simple):

1. **Audit every real-time short-cert race in `crates/kixel/src/control/test.rs`:**
   - Identify every fixture path that mints a `short` (`WAIT = 10 s`) real-time
     certificate and then exercises multi-step refusal backoff while asserting
     live peer links remain up before revocation/expiry.
   - Also inspect the `offline_boot_accepts_only_the_last_authorized_mesh`
     shutdown failure noted in `#47` and fix its root cause if it shares the
     same clock or readiness race (or file a focused follow-up issue if
     distinct).
2. **Replace wall-clock racing with an explicit renewal/expiry trigger on host-time TLS:**
   - Because `control::test` runs real QUIC sockets and `rustls` certificate
     checks (which already require `kio::clock::host_time()`), do not try to
     switch real-TLS handshakes onto `kio::clock` simulated time. Instead,
     mint a normal-lifetime TLS certificate for the live link and inject a
     deterministic renewal trigger / backoff clock (and explicit expiry/grant
     deadline advancement for `ongoing_refusals_never_extend_the_last_grant`)
     so the test drives each of the four panel refusal/backoff transitions and
     the final revocation/expiry deterministically without racing wall time.
   - Preserve the exact contract tested today: traffic flows across all four
     panel refusal/backoff transitions, certificate serial/status readback
     matches each step, ongoing refusals never extend the last grant beyond its
     deadline, and traffic stops immediately once a verified revocation or
     expiry takes effect.
3. **Verify determinism and guard strength:**
   - Run the control renewal suite repeatedly in parallel (and under CPU
     contention via `quest gate`) with zero flakes, and verify that removing
     the revocation/expiry guard still fails the test.

Tests: `just ci` and repeated parallel runs of `control::test` renewal tests
under `quest gate`.

## Closes

- [kixel-ai/kixel#47](https://github.com/kixel-ai/kixel/issues/47) - renewal tests can outlive their 10 s certificate on a saturated host

## Related

- [Rewrite control-plane state machines into proven Rattle crate kixel_control](/quest/m3/rattle-control-core.md) - touches `crates/kixel/src/control/` and `control/test.rs`; align clock/signal hooks with `kixel_control` if merged first
