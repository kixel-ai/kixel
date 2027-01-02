# [S] Run expensive checks nightly and block releases on them

## Goal

The full Nix build, the NixOS VM tests and the x86-64 gate run nightly on
`main`, outside every merge. `release.yml` publishes nothing unless a nightly
passed on the exact commit being tagged.

Non-goals: new expensive tests; a `stable` branch, since releases are `v*` tags
on `main`.

## Plan

Audit, 2027-01-02: `flake.yml` ran 46 times on `main` for 7.09 h (average 9.2
minutes, at most 17.4) with no failures in 37 completed runs. It also runs for
docs-only pushes. It never runs the VM tests, so only agents did, locally.

Decided with the maintainer: a scheduled and dispatchable nightly on
`public-async`, and a release gate like `kixel-ai/snek`'s
`scripts/require-nightly.sh` (rejected: keeping the Nix build on every push, or
running it only at release time, when a break would surface late).

1. **`quest.toml`:** add `tier = "nightly"` tests, on `linux/x86_64`, for
   `nix build .#kixel` and for the `nixos` and `nixos-control` checks, the
   latter with `capabilities = ["kvm"]`.
2. **`.github/workflows/nightly.yml`:** run
   `quest test --tier nightly --all` on `schedule` and `workflow_dispatch`, for
   `main` only, on `[self-hosted, Linux, X64, public-async]`. The nightly tier
   includes the gate, so this is also the x86-64 run of every proof and test.
   Never cancel a run in progress. Report failures from a separate `alert.yml`
   on `workflow_run`, as `klaw` does, so that no skipped alert job appears in the
   nightly that the release gate reads.
3. **Release gate:** add `scripts/require-nightly.sh` and a `require-nightly`
   job that `release.yml`'s publish job needs, with `actions: read`. Accept only
   a successful `nightly.yml` run on `main`, from this repository, whose head
   SHA is the tagged commit, and in which every job succeeded. To release,
   dispatch the nightly on `main`, wait for it to pass, then tag the SHA it
   tested. A dispatch always tests the tip of `main`, so tagging first can leave a
   tag that no nightly will ever cover. Document this order in `CONTRIBUTING.md`.
   The maintainer chose to have no bypass (rejected: a protected environment that
   lets one release skip the nightly). During a runner outage, change
   `release.yml` in a reviewed PR.
4. **Test the script** against recorded API responses in a fast gate test: no
   run, another commit, a fork, a failed run, a skipped job, and a pass. Each
   refusal must fail if its condition is removed.
5. **Stop compiling the dependency graph twice.** `nix/test.nix` builds
   `kixel-test-client` in a second `buildRustPackage`. Try a second output of
   the `kixel` derivation, built by its own `cargo build` in the same target
   directory so features do not unify. Keep it only if it is measurably faster
   and the shipped binary is unchanged.
6. **Delete `flake.yml`.** Drop `nix build .#kixel` and `nix flake check` from
   the Tests and Hosts sections of the open quests, except where a quest changes
   `nix/` or the packaging itself. Update step 1 of
   [the v0.1.0 release](/quest/m1/release-v0-1-0.md) and `CONTRIBUTING.md`.

Tests: dispatch a real nightly and record its wall time. Show that breaking the
NixOS module fails it, and that the release script refuses a commit without a
passing nightly.

## Waiting

- kixel-ai/dotfiles: admit `nightly.yml` to `public-async` and give those runners KVM (kixel-ai/dotfiles#2321, steps 1 and 2). Check: `ci-runner-groups.toml` lists `kixel/.github/workflows/nightly.yml@refs/heads/main`, and the issue confirms KVM or names a label to pin.

## Related

- [Cache the merge gate and stop cold Nix work in pull requests](/quest/m0/cached-merge-gate.md) - keeps the cheap Nix checks in the merge gate
- [Cut and verify kixel v0.1.0 release](/quest/m1/release-v0-1-0.md) - checks Nix by hand until this lands
