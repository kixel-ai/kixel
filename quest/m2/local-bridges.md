# [S] Add thin, separate-crate local device bridges

## Goal

Establish the pattern for optional local device bridges (such as cameras and
mics) as thin, standalone workspace crates/binaries that speak standard MoQ to
the local `kixel` node—keeping heavy media and V4L2/ALSA dependencies
completely out of the core `kixel` cache/proxy binary—and build the first
bridge pulled by a real deployment.

Non-goals: compiling media stacks into the core `kixel` binary; robotics
protocol bridges (ROS 2/DDS, MAVLink, and LeRobot live in
[`moq-dev/robots`](https://github.com/moq-dev/robots), which speaks plain MoQ
to a local `kixel` node or any `moq-relay`); building multiple speculative
connectors before a user pulls them; or rebuilding a multi-kind daemon
supervisor or PaaS SDK.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Defer local bridges to `m2` and keep them as separate thin crates/binaries.** ✅
  Protects the core `kixel` node binary's size, compile time, and simplicity
  ([VISION.md](/VISION.md)) while making bridges easy to add one at a time
  when a real workload needs them (rejected: bundling bridges into the core
  binary in `m1`).

Scope narrowed 2026-12-30 after launching [`moq-dev/robots`](https://github.com/moq-dev/robots):
robotics bridges (ROS 2, MAVLink, LeRobot) are owned by `moq-dev/robots`
rather than this repository, keeping `kixel` focused on the per-device
networking/cache/proxy daemon.

Decided 2026-12-30 with the maintainer (`/quest-plan`, 24h audit follow-up):

- **Keep `local-bridges.md` parked until `m1` ships (deferring PR #10).** ✅
  Keeps engineering focus on the `m1` critical path (`tcp-proxy`, `udp-proxy`,
  and `control-client`) until a real deployment pulls `kixel-media` (rejected:
  unblocking `m2` local bridges while `m1` is still unfinished).

Implementation guidance:

- Keep each bridge in its own crate (e.g. `crates/kixel-media`) connecting to
  the local `kixel` node over standard localhost MoQ (`moq-tokio` + `moq-auth`
  JWT) with zero special daemon IPC socket.
- Once `m1` ships and the maintainer confirms the first bridge workload below,
  split any additional bridges into their own `[S]`/`[M]` quests only when
  pulled.

## Required

- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - finish `m1` control-panel integration before starting `m2` bridges
- [Explicit 1:1 UDP datagram proxying over kixel-net datagrams](/quest/m1/udp-proxy.md) - finish `m1` TCP/UDP proxying before starting `m2` bridges

## Waiting

- Maintainer: Which local bridge has the first real deployment pulling it once `m1` ships?
  - Local camera/mic (`kixel-media` on `moq-video`/`moq-audio`) (Recommended) - fastest to dogfood on any laptop or edge box
  - Drop for now - keep `kixel` strictly as cache + proxy until users request a specific bridge
