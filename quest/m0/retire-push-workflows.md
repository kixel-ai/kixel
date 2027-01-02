# [XS] Retire the uncached push workflow and pre-push hook

## Goal

The merge queue is the only gate in front of `main`. `check.yml` and the
pre-push hook, which repeat the same checks, are gone, and measured landings
take under 10 minutes.

## Plan

`check.yml` averaged 9.3 minutes on `main`, up to 13.4, and had no failures in
43 completed runs. It runs after the merge, so it cannot stop a bad one.

1. Confirm that the `Quest land` ruleset requires the queue on `main`, and that
   a PR with a failing test is handed back instead of landing.
2. Delete `.github/workflows/check.yml` and `.githooks/pre-push`. Remove them
   from `quest.toml` paths, `CONTRIBUTING.md`, `rattle/README.md` and
   [the Rust retirement quest](/quest/m3/retire-rust-and-publish-mir2rs-crates.md).
3. Record the queue's wall time for at least 10 landings, including one that
   changes `Cargo.lock` and one that changes a proof. If any takes over 10
   minutes, find the slow step and fix it here. Never raise a timeout or drop a
   check that catches bugs to get there.

## Required

- [Add the merge queue workflows](/quest/m0/merge-queue.md) - the queue must exist before it replaces these
- [Run expensive checks nightly and block releases on them](/quest/m0/nightly-release-gate.md) - runs the proofs and tests on x86-64, which only `check.yml` does in CI today

## Waiting

- kixel-ai/dotfiles: enroll `kixel` in the merge queue (kixel-ai/dotfiles#2321, step 3). Check: `gh api repos/kixel-ai/kixel/rulesets --jq '.[].name'` lists `Quest land`.
