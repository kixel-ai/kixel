# m2: post-v0.1 live-networking capabilities and upstream graduation

## Goal

Deliver the remaining [VISION.md](/VISION.md) capabilities (`N:1` anycast
`PUBLISH`/`LISTEN` shipped in PR #12; dynamic private LAN IP enrollment and
DHCP re-enrollment shipped in PR #42) once `m1` ships and is validated with
real traffic:

- client JWT `dial`/`accept` authorization for direct `1:1` `kixel-net`
  tunnels and flows;
- headless mesh/proxy-only operation without mandatory public listener TLS;
- bridge exclusion, sticky-interface renewal, and event-driven OS notifications
  for wildcard LAN IP selection;
- fail-closed policy replacement proofs and deterministic simulated-clock
  control renewal tests;
- full MoQ API alignment: upstream priority demotion, default standby failover,
  wire implementation token, two-phase drain, live peer grant updates, client
  JWT `jti` metadata and hidden-publish exclusions, TCP 0-RTT + exact
  `--expose` matching, and upstream-backed `moq-stats`, cluster-TLS, and
  runtime `kixel` toggle adoption;
- `swole` physics-limit data-plane benchmarks and cap-free, zero-copy/batched
  TCP and UDP proxy hot paths pushed near hardware ceilings; and
- splitting `kixel-00` wire extensions out of `moq-dev/moq` into
  `kixel-ai/kixel` (stable `crates.io` graduation and `snek release` live in
  [m3](/quest/m3/stable-moq-deps.md) once `kixel-00` is pure Rattle).
