# m0: repository scaffolding and packaging

## Goal

Stand up a clean, fast Rust workspace for `kixel` pinned to `moq-dev/moq` via
Cargo git dependencies, with `justfile`, `quest.toml`, CI, Nix flake, and OCI
release packaging ready from day one.

Merges to `main` take 10 minutes at most, and every check earns its compute.
Cheap checks run in front of `main`, reusing passes for unchanged inputs.
Expensive ones run nightly and block releases instead.

## Plan

Decided 2027-01-02 with the maintainer (`/quest-plan`, compute audit):

- **Split the checks by cost, and delete none.** ✅ The audit found no proof or
  test worth cutting. The Rattle proofs take 4.4 s warm and the tests 15.7 s. The
  waste is in rebuilding the same things without a cache, on every push and in
  every agent session (rejected: dropping proofs or tests to save time).
- **Move the full Nix build and the VM tests to a nightly that blocks
  releases.** ✅ They take 7-28 minutes, and the cheap Nix checks that stay in
  the gate catch the common breaks (rejected: keeping them on every PR or push).
- **Land through the self-hosted merge queue.** ✅ Its runners keep the Nix
  store and compiled crates between jobs (rejected: cached GitHub-hosted
  runners).
