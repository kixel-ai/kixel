# [XS] Add the merge queue workflows

## Goal

`kixel` has the `queue.yml` and `queue-build.yml` that Kixel Quest's merge queue
needs to test each candidate for `main` on a warm self-hosted runner, so
[kixel-ai/dotfiles#2321](https://github.com/kixel-ai/dotfiles/issues/2321) can
enroll it.

Non-goals: enrolling the repository or deleting the old workflows
([retire-push-workflows.md](/quest/m0/retire-push-workflows.md)).

## Plan

Decided with the maintainer: a self-hosted queue on `public-linux-arm64`
(rejected: hosted runners with a cache, or keeping the checks after merge).

- Copy the current shape from `moq-dev/robots`. `queue.yml` runs on pushes to
  `quest-queue/main/candidate` and calls `queue-build.yml@main`. The required
  check is `Queue / Check`.
- Run Quest's `queue-run` action, pinned by SHA, with `check-picks: "true"` and
  `nix develop --command just ci --fail-fast`. Set `QUEST_GATE_PRIORITY: 1`.
- Grant `id-token: write` to the build job alone, so that candidates publish
  passes, as `snek` and `klaw` do. Only the queue can write the candidate ref, and
  only reviewed PRs enter the queue. Keep the protected-ref `if:`, because
  unreviewed code must never reach the runner.
- Set `timeout-minutes` as a backstop for a hung job. It does not enforce the
  10-minute goal.
- The queue is ARM64 only. x86-64 runs in the nightly.

After merging, comment on the dotfiles issue that its third step is ready.

Tests: `actionlint`, `zizmor`, and the exact queue command run locally. The first real candidate is checked in
[retire-push-workflows.md](/quest/m0/retire-push-workflows.md).

## Required

- [Cache the merge gate and stop cold Nix work in pull requests](/quest/m0/cached-merge-gate.md) - the queue runs its `just ci`

## Related

- [Retire the uncached push workflows](/quest/m0/retire-push-workflows.md) - follows once the queue lands PRs
