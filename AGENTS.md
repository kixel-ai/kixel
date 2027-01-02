`kixel` is the open-source live-networking node binary on MoQ: in-network cache/fan-out, local mTLS peering, `1:1` TCP/UDP `DIAL` proxying, `N:1` anycast `PUBLISH`/`LISTEN`, and the `kixel.ai` control-panel client (see [VISION.md](VISION.md)).

## Upstreams & Downstreams

- **Upstreams:** `moq-dev/moq` (`moq-relay`, `moq-tokio`, `moq-auth`, `moq-crypto`, `moq-json`, `moq-net`, `moq-stats`, `kixel-net`, `kio` via Cargo git deps); `kixel-ai/snek` and `kixel-ai/rattle` (pinned via `flake.lock` for proven Rattle cores in `rattle/`). Read pinned crate source before wrapping APIs (and check upstream before adding features, e.g. `moq-cli` `capture`).
- **Siblings / Downstreams:** `moq-dev/robots` (ROS 2, MAVLink, LeRobot bridges — out of scope); `moq-dev/moq.pro` (private — `kixel.ai` control panel, Mesh dashboard, `kixel.ai/install`; never cite its internal paths here).

## Required

- Exercise every Plan-required invariant end-to-end against real `kixel` nodes before closing a quest, and verify refusal/revocation tests fail if the guard is removed.
- Rattle cores live in `rattle/` (see [rattle/README.md](rattle/README.md)): never hand-edit `rattle/*/src/generated/`; after editing `.rt`/`.antt` sources or `snek.toml`, regenerate first inside `nix develop` with `just mir` (or `snek prove --write && ./scripts/materialize.sh` without R2 upload access), then verify with `just rattle` or `just ci`.
- When changing `Cargo.lock`, `flake.nix`, `flake.lock`, `nix/`, `rattle/*/Cargo.toml`, or `rattle/**/*.rs`, run `nix build .#kixel --no-link` (and `nix flake check` on Linux); PRs run no GitHub Actions CI.

Quests: before any work, run `quest context` (plus `quest context rust` / `nix` when editing Rust or Nix) and follow it, or read https://github.com/kixel-ai/quest/blob/main/docs/context.md where `quest` is not installed, unless this session already holds its rules.
