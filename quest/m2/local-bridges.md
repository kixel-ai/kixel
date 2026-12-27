# [S] Add thin, separate-crate local device and protocol bridges

## Goal

Establish the pattern for optional local bridges (cameras, mics, ROS, MAVLink)
as thin, standalone workspace crates/binaries that speak standard MoQ to the
local `kixel` node—keeping heavy media, DDS, V4L2/ALSA, and MAVLink
dependencies completely out of the core `kixel` cache/proxy binary—and build
the first bridge pulled by a real deployment.

Non-goals: compiling media or robotics protocol stacks into the core `kixel`
binary; building multiple speculative connectors before a user pulls them; or
rebuilding a multi-kind daemon supervisor or PaaS SDK.

## Plan

Decided 2026-12-27 with the maintainer (`/quest-plan`):

- **Defer local bridges to `m2` and keep them as separate thin crates/binaries.** ✅
  Protects the core `kixel` node binary's size, compile time, and simplicity
  ([VISION.md](/VISION.md)) while making bridges easy to add one at a time
  when a real workload needs them (rejected: bundling cameras/mics/ROS/MAVLink
  into the core binary in `m1`).

Implementation guidance:

- Keep each bridge in its own crate (e.g. `crates/kixel-media`,
  `crates/kixel-mavlink`, or `crates/kixel-ros`) connecting to the local
  `kixel` node over standard localhost MoQ (`moq-tokio` + `moq-auth` JWT) with
  zero special daemon IPC socket.
- Once the maintainer picks the first bridge workload below, split any
  additional bridges into their own `[S]`/`[M]` quests only when pulled.

## Waiting

- Maintainer: Which local bridge has the first real deployment pulling it once `m1` ships?
  - Local camera/mic (`kixel-media` on `moq-video`/`moq-audio`) (Recommended) - fastest to dogfood on any laptop or edge box
  - MAVLink drone telemetry/control (`kixel-mavlink`) - best if a drone/SITL fleet is the first live user
  - ROS 2 topic bridge (`kixel-ros`) - best if a ROS 2 robot deployment is first
  - Drop for now - keep `kixel` strictly as cache + proxy until users request a specific bridge

## Required

- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the local `kixel` node that bridges connect to over MoQ
