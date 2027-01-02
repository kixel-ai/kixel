# [S] Drive node report tests without wall-clock sleeps

## Goal

The tests in `crates/kixel/src/control/test/reports.rs` step the report cadence
themselves instead of sleeping through real one-second intervals. They keep
every assertion about what a node reports and what it never sends.

Non-goals: changing the production cadence, or shortening `INTERVAL` in tests.

## Plan

Measured on `main` on 2027-01-02 (205 tests, 15.7 s wall, 190 s summed). These
tests wait on `report::INTERVAL`:

| Test | Time |
| --- | --- |
| `reports_count_only_local_clients_and_leak_no_local_name` | 9.0 s |
| `reports_survive_token_refresh_and_relay_rebuild` | 6.4 s |
| `static_nodes_collect_and_publish_no_stats` | 2.1 s |
| `reports_encode_nothing_until_read` | 1.0 s |

The slowest tests today are the 10 s certificate waits that
[the renewal quest](/quest/m2/simulated-clock-renewal-tests.md) removes. After
it, the first test here sets the suite's wall time.

- Release `Reporter::run`'s ticks from the test, through the same kind of seam
  the renewal quest adds for control timers. Keep QUIC and TLS on host time.
- Where a test shows that nothing was sent, release several ticks, then send a
  marker over the same link and wait for it. That orders the check after any
  report that should not exist, where a sleep only makes one likely to have
  arrived.
- Run `reports_encode_nothing_until_read` on paused Tokio time if `kio::clock`
  follows it there.
- Keep the one-second wait for an outbound peer with an empty scope
  (`UNSCOPED_WAIT` in `integration/proxy.rs`). Such a peer runs no tunnel
  service, so there is no event to wait for. Two tests use it, in parallel.

Tests: for each changed test, make the node send or leak what the test forbids
and show that it fails. Run the suite repeatedly in parallel under `quest gate`,
and record its wall time before and after.

## Required

- [Remove real-clock 10 s certificate races from control renewal tests](/quest/m2/simulated-clock-renewal-tests.md) - adds the timer seam this reuses, in the same files

## Related

- [Wait for refused cluster dials instead of a fixed second](/quest/m2/observe-refused-dials.md) - the other remaining sleep in the control tests
