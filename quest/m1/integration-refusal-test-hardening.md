# [S] Fix broken refusal tests, lost wakeups, and busy-spin loops in integration tests

## Goal

Fix the broken refusal tests, race conditions, CPU busy-spins, and untimed
awaits audited in PRs `#37` and `#41` across `crates/kixel/src/integration/`,
`crates/kixel/tests/env.rs`, and `crates/kixel-test-client/src/main.rs`, and
verify every refusal test fails if its guard is removed.

Non-goals: refactoring the 10 s real-clock certificate renewal fixture tracked
separately in [issue #47](https://github.com/kixel-ai/kixel/issues/47); or
rewriting `kixel-test-client` in Rattle (`m3`).

## Plan

1. **Fix broken refusal and negative tests (`crates/kixel/src/integration/`):**
   - `admission.rs:107-118`: split the combined wrong-root + expired JWT test
     into two independent assertions (one valid-time wrong-root JWT, one
     matching-root expired JWT) so removing either guard fails the suite. Fix
     `explicit_scopes_keep_kixel_tunnels_empty_by_default` (`L121-130`) to test
     `PrefixInput::None` (the actual default) instead of `PrefixInput::Many(vec![])`.
   - `anycast.rs:437-469`: add an observable relay-side ordering barrier on
     the same link after `denied_listener_switch.listen(...)` (such as
     registering and observing an authorized marker claim on that link) before
     publishing from `all_publisher_port`, so the relay has demonstrably
     processed the denied listen attempt rather than racing claim propagation
     (`Port::poll_synced` only waits for initial remote claims).
   - `anycast.rs:209-224`: fix the `kio::wait` / `poll_route` lost-wakeup bug
     where `Poll::Ready(toward)` with `toward.len() != 1` returned
     `Poll::Pending` without re-registering `waiter`.
   - `anycast.rs:289-391`: make the push-buffer pressure test deterministic
     under both fast and loaded scheduling instead of relying on wall-clock
     timing over 64 concurrent tracks.
   - `cache.rs:270-318`: publish a local marker broadcast on `edge.origin`,
     wait for upstream `b` to observe that marker, and assert no forbidden
     `tenant-a/cam` route appeared up through the marker (matching the pattern
     in `crates/kixel/src/control/test.rs:1497-1504`, excluding the marker
     itself from the negative assertion) in
     `upstream_links_never_transit_between_upstreams`.
2. **Eliminate busy-spins and untimed awaits (`integration/proxy.rs`,
   `integration/{cache,anycast}.rs`, `kixel-test-client/src/main.rs`):**
   - Replace the 100% CPU `yield_now()` spin loops in `proxy.rs` (`stays_refused`,
     `wait_for_tunnel`, `wait_for_flow`) with short timed sleeps / event waits,
     and raise `expect_reset`'s 1 s timeout (`L290`) to match the suite's 10 s
     timeout bound.
   - Wrap all untimed `recv_group()`, `read_frame()`, `warnings.recv()`,
     `request()`, and `subscribe()` awaits in `integration/{cache,anycast,proxy}.rs`
     and `crates/kixel-test-client/src/main.rs:72-78` with explicit timeouts so
     a stalled stream fails with a diagnostic instead of hanging the runner.
3. **Close subprocess CLI/env test gaps (`crates/kixel/tests/env.rs`):**
   - Add secret-redaction subprocess tests for malformed/non-UTF-8
     `--control-token-file`, `KIXEL_TOKEN_FILE` combined with `--control`, and
     separated `["--", "--token", SECRET]` arguments.
   - Fix the Windows path separator assumption in `tests/env.rs:153` and move
     the 32-process `proptest!` prefix check to a fast unit proptest plus a
     handful of real-binary cases.
   - Verify every modified refusal test fails when its corresponding guard is
     temporarily disabled.

Tests: `just ci` and `nix flake check` (confirming `kixel-test-client` passes).

## Related

- [Issue #47](https://github.com/kixel-ai/kixel/issues/47) - saturated-host 10 s renewal certificate test flake
