# kixel questline

## Goal

Organize `kixel`'s open-source live-networking work as visible, versioned
quests aligned with [VISION.md](/VISION.md), grouped into milestones ordered by
priority:

- [m0](/quest/m0/README.md): repository scaffolding, Cargo workspace, Nix/OCI packaging, and CI (shipped).
- [m1](/quest/m1/README.md): core `kixel` node — in-network cache and local fan-out, `1:1` `DIAL` TCP and UDP proxying, and the `kixel.ai` control-panel client.
- [m2](/quest/m2/README.md): post-v0.1 live-networking capabilities and upstream graduation (`N:1` anycast `PUBLISH`/`LISTEN` shipped; remaining work covers client JWT tunnels, headless proxy mode, dynamic LAN IP re-enrollment, splitting `kixel-00` extensions out of `moq-dev/moq`, and stable crates.io dependencies).
