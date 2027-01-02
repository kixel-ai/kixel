# [S] Cache the merge gate and stop cold Nix work in pull requests

## Goal

`quest test --tier gate` checks everything a merge to `main` needs, runs only
what a change reaches, and reuses passes across hosts. A docs or quest change
passes in seconds, and a cold run that reaches every test takes under 10
minutes on a queue runner. Pushing stops rerunning `just ci` from scratch.

Non-goals: removing any proof, test or lint; the queue workflows
([merge-queue.md](/quest/m0/merge-queue.md)); the full Nix build and VM tests
([nightly-release-gate.md](/quest/m0/nightly-release-gate.md)).

## Plan

Audit, 2027-01-02:

- Agents spent 30.35 h waiting on `quest gate` over 372 sessions, 30-59% of
  implementation time. `nix build` (119 runs, 7.62 h) and `nix flake` (87 runs,
  9.65 h) dominate it, because `AGENTS.md` and `CONTRIBUTING.md` ask for both.
- `git push` spent 2.32 h in `.githooks/pre-push`, which runs all of `just ci`
  whatever changed.
- No binary cache holds the pinned `snek`, so each GitHub-hosted run compiles it
  for 4-6.5 minutes. The Rattle checks themselves take 4.4 s warm, 30 s cold.
- The tests take 15.7 s (205 tests under `cargo-nextest`) once built.

Decided with the maintainer: cached `quest.toml` tests and `cargo-nextest`
(rejected: a GitHub Actions cache on hosted runners).

1. **`quest.toml`:** set `task_cache = "public"`, `ci = false`, `shell` and
   `cache = ["devShells.default"]`. Move the tests to `tier = "gate"`, and put
   `format`, `quest` and `release-sign` in `phase = "fast"`. Give `clippy` and
   `test` `caches = ["mbx"]` and separate target directories, and run `test`
   with `cargo nextest run --workspace --all-features`. There are no doctests
   today, which nextest would skip.
2. **Keep both clippy runs.** `--package kixel --bins` catches code that only
   compiles because a dev-dependency enables `moq-relay`'s `_test` feature.
3. **Check every `paths` list against what its command reads.** A missing input
   lets a stale pass land a break. In particular, `test` and `clippy` read
   `rattle/*/src/generated/`, and `rattle` reads `.gitattributes`.
4. **Add cheap Nix gate tests** for `Cargo.lock`, `flake.nix`, `flake.lock`,
   `nix/` and Cargo manifests. On every platform, build `.#kixel.cargoDeps`,
   which fails on a stale `outputHashes` entry, the usual `moq-bump` mistake. On
   Linux alone, where the flake defines them, build `nixos-guards` and evaluate
   the two VM checks without building them. The two builds took 20 s and 7 s
   here.
5. **Add a workflow lint** (`actionlint`, `zizmor`) for `.github/`.
6. **Publish the dev shell** with `.github/workflows/nix-cache.yml`, calling
   Quest's `nix-cache-publish.yml` for x86-64 and ARM64 Linux and ARM64 macOS
   with `verify: true`, as `moq-dev/robots` does. Every host then downloads
   `snek` instead of compiling it.
7. **`just ci` runs the gate tier** and passes its arguments on to `quest test`,
   as the queue adds `--fail-fast`. The pre-push hook runs the tests the push
   affects, so an unchanged tree pushes on cached passes.
8. **Docs:** update `CONTRIBUTING.md` and `rattle/README.md`. Narrow the last
   `## Required` rule in `AGENTS.md` to changes that edit `nix/` or the packaging
   in `flake.nix`, which still run `nix build .#kixel --no-link` and
   `nix flake check`. Lockfile and `rattle/` changes rely on the gate.
   `flake.yml` keeps building `main` until the nightly replaces it.

Tests: show that a broken input reruns and fails each test (one per `paths`
list), that a wrong `outputHashes` value fails its Nix test, and that a second run
reuses every pass. Run `just ci` on ARM64 macOS too. Record cold and warm wall
time on Linux ARM64 and x86-64.

## Related

- [Land main through the merge queue](/quest/m0/merge-queue.md) - runs this gate on every candidate
- [Run expensive checks nightly and block releases on them](/quest/m0/nightly-release-gate.md) - takes over the full Nix build and VM tests
