# kixel questline

## Goal

Organize `kixel`'s open-source live-networking work as visible, versioned
quests aligned with [VISION.md](/VISION.md), grouped into milestones ordered by
priority:

- [m0](/quest/m0/README.md): repository scaffolding, Cargo workspace, Nix/OCI packaging, and CI.
- [m1](/quest/m1/README.md): core `kixel` node — in-network cache and local fan-out, `1:1` `DIAL` TCP and UDP proxying, and the `kixel.ai` control-panel client.
- [m2](/quest/m2/README.md): extensions pulled by real workloads — `N:1` anycast `PUBLISH`/`LISTEN`, thin separate-crate local bridges, and extracting `kixel-net` from `moq-dev/moq`.
