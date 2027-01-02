#!/usr/bin/env bash
set -euo pipefail

# Git exports GIT_DIR to a hook run from a linked worktree. Left set, the
# git init below reinitializes that repository and marks it bare.
git_env=$(git rev-parse --local-env-vars)
# shellcheck disable=SC2086
unset $git_env

# snek list selects [rs] programs. A library used only by Rattle has no Rust.
materialize() {
    local programs crate
    programs=$(snek list)
    while IFS= read -r crate; do
        [ -n "$crate" ] || continue
        snek rs materialize "$crate"
    done <<< "$programs"
}

case "$*" in
    "") materialize ;;
    --check)
        # Reproduce the complete tree, including manifest.sha256. Checking the
        # committed checksums alone would trust a stale but self-consistent tree.
        scratch=$(mktemp -d)
        trap 'rm -rf "$scratch"' EXIT
        # snek reads the source ledger with git ls-files, including untracked files.
        git init -q "$scratch"
        tar --exclude='*/src/generated' -cf - .gitattributes snek.toml rattle | tar -xf - -C "$scratch"
        (cd "$scratch" && materialize)
        diff -qr --no-dereference rattle "$scratch/rattle"
        ;;
    *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac
