# kixel questline

## Goal

Organize `kixel`'s open-source live-networking work as visible, versioned
quests aligned with [VISION.md](/VISION.md), grouped into milestones ordered by
priority:

- [m0](/quest/m0/README.md): repository scaffolding, Cargo workspace, Nix/OCI packaging, and CI (shipped), plus merges to `main` within 10 minutes and a nightly that blocks releases.
- [m1](/quest/m1/README.md): core `kixel` node — in-network cache and local fan-out, `1:1` `DIAL` TCP and UDP proxying, and the `kixel.ai` control-panel client.
- [m2](/quest/m2/README.md): post-v0.1 live-networking capabilities (`N:1` anycast `PUBLISH`/`LISTEN` and dynamic LAN IP re-enrollment shipped; remaining work covers client JWT tunnels, headless proxy mode, and splitting `kixel-00` extensions out of `moq-dev/moq` into `kixel-ai/kixel`).
- [m3](/quest/m3/README.md): full Rattle/snek rewrite — proven sans-IO cores (`mir2rs`), native Rattle `kixel` node and `kixel-test-client` binaries, stable `crates.io` graduation (`kixel-00` via `snek release`), and full Rust retirement.
