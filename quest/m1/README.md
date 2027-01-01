# m1: core node — cache, local peering, TCP/UDP proxy, and kixel.ai control

## Goal

Ship the v0.1 `kixel` binary described in [VISION.md](/VISION.md): a drop-in
local data plane and in-network cache for `kixel.ai` traffic that fans out MoQ
broadcasts locally (one upstream copy, zero per-viewer uplink tax), peers
directly between local nodes over `moq-relay`'s native mesh-CA mTLS (with
certificate revocation), admits local clients with standard `moq-auth` JWTs,
proxies explicit `1:1` TCP streams and UDP datagrams over `kixel-net` `DIAL`,
ships an unprivileged NixOS `services.kixel` module, and connects to `kixel.ai`
as its control panel.

Non-goals: moving the `kixel-00` extensions out of `moq-dev/moq` (deferred to
[m2](/quest/m2/README.md)); local media bridges (cameras/mics are already
covered by upstream `moq-cli` `capture`); robotics protocol bridges (ROS 2,
MAVLink, LeRobot — owned by [`moq-dev/robots`](https://github.com/moq-dev/robots));
TUN/virtual IP interfaces; NAT traversal/STUN/ICE; Chord rings; E2EE; or
standalone control-plane servers / offline PKI (`N:1` anycast `PUBLISH`/`LISTEN`
already shipped under [m2](/quest/m2/README.md) in PR #12).
