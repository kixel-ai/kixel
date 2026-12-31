`kixel` is the open-source live-networking node binary on MoQ: in-network cache/fan-out, local mTLS peering, `1:1` TCP/UDP `DIAL` proxying, `N:1` anycast `PUBLISH`/`LISTEN`, and the `kixel.ai` control-panel client (see [VISION.md](VISION.md)).

## Upstreams & Downstreams

- **Upstreams:** `moq-dev/moq` (`moq-relay`, `moq-tokio`, `moq-auth`, `moq-net`, `kixel-net`, `kio` via Cargo git deps). Check upstream before adding features here (e.g. `moq-cli` `capture`).
- **Siblings / Downstreams:** `moq-dev/robots` (ROS 2, MAVLink, LeRobot bridges — out of scope here); `moq-dev/moq.pro` (private — `kixel.ai` control panel, Mesh dashboard, and `kixel.ai/install`; never cite its internal paths here).

## Commands

- Run Rust and quest checks inside the Nix dev shell: `nix develop --command just ci` (`just check` + `quest check`; `quest` is installed on the host outside the dev shell).
- PRs run no GitHub Actions CI. When changing `Cargo.lock` (e.g. `just moq-bump`), `flake.nix`, or `nix/`, also run `nix build .#kixel --no-link` (and `nix flake check` on Linux) and keep `kio`'s `outputHashes` in sync.

## Required

- Read the pinned `moq-dev/moq` and `usage-rs` crate source before wrapping their APIs; do not assume semantics (`moq-relay`'s `_test` dev-dep unifies features like `web` that are disabled in release builds, and `kixel` bypasses `moq_relay::Config::load`).
- Never close or delete a quest until every Plan-required invariant is exercised end-to-end against real `kixel` nodes (not stubbed `moq_relay::test_config()` or fake-request unit tests), and verify refusal/revocation tests fail if the guard is removed.
- Prove `Policy`, `Cli`, and config fail-closed invariants with property tests (`proptest`); never echo secrets on parse errors or accept raw `--token` flags.
- Pre-1.0: change and simplify CLI/config directly instead of adding compatibility shims.

Quests: before any work, run `quest context` (plus `quest context rust` / `nix` when editing Rust or Nix) and follow it, or read https://github.com/kixel-ai/quest/blob/main/docs/context.md where `quest` is not installed, unless this session already holds its rules.
