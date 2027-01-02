# m2: post-v0.1 live-networking capabilities and upstream graduation

## Goal

Deliver the remaining [VISION.md](/VISION.md) capabilities (`N:1` anycast
`PUBLISH`/`LISTEN` already shipped in PR #12) once `m1` ships and is validated
with real traffic:

- client JWT `dial`/`accept` authorization for direct `1:1` `kixel-net`
  tunnels and flows;
- headless mesh/proxy-only operation without mandatory public listener TLS;
- auto-detected private LAN IP enrollment and DHCP re-enrollment (including
  bridge exclusion, sticky-interface renewal, and event-driven OS notifications)
  for LAN and robot-fleet deployments;
- fail-closed policy replacement proofs and deterministic simulated-clock
  control renewal tests;
- `swole` physics-limit data-plane benchmarks and cap-free, zero-copy/batched
  TCP and UDP proxy hot paths pushed near hardware ceilings; and
- splitting `kixel-00` wire extensions out of `moq-dev/moq` into
  `kixel-ai/kixel` and graduating off `moq-dev/moq` git-main `_kixel` pins onto
  stable crates.io releases once `kixel-00` stabilizes.
