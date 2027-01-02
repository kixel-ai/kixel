# [XS] Wait for refused cluster dials instead of a fixed second

## Goal

`refused()` in `crates/kixel/src/control/test.rs` passes only after the relay
has tried the dial and failed it for the expected reason.

## Plan

`static_and_control_dials_reject_another_leaf_under_the_same_ca_and_ip` (4.8 s)
checks that a node refuses a peer whose certificate is unlisted or revoked. It
watches for a second and passes if no session appears, so it also passes when a
slow host never dialed. That is weak evidence for a security guard, and it costs
a second for each of the four cases.

`moq-relay`'s `cluster::Peers` does not show failed dials. Once it does, wait for
a failure recorded after the configuration under test was applied, and check its
reason.

Tests: remove the fingerprint check and then the revocation check, and show that
the test fails each time.

## Waiting

- moq-dev/moq: `PeerState` reports a failed dial, including the first one ([moq-dev/moq#15310](https://github.com/moq-dev/moq/issues/15310), planned as `last_error` in [its relay observability quest](https://github.com/moq-dev/moq/blob/main/quest/0.24/relay-stall-failover-and-nodes-observability.md)). Check: `PeerState` in `rs/moq-relay/src/nodes.rs` has the field, and the revision pinned in `Cargo.lock` includes it.

## Related

- [Drive node report tests without wall-clock sleeps](/quest/m2/drive-report-tests-without-sleeps.md) - removes the other control test sleeps
