set shell := ["bash", "-euo", "pipefail", "-c"]

check: rattle fmt clippy test release-sign-smoke

ci: check
    quest check

# Read-only gates. Fetch also seeds the translator on a host with only a cached proof.
rattle: prove
    snek upload --check
    snek fetch
    ./scripts/materialize.sh --check

toolchain:
    snek toolchain

prove: toolchain
    snek prove --check
    for dir in rattle/*; do \
        [ -d "$dir/src" ] && [ -f "$dir/snek.toml" ] || continue; \
        if grep -rq --include='*.rt' -E '^[[:space:]]*#\[test\]' "$dir/src"; then \
            snek prove --tests "$(basename "$dir")"; \
        fi; \
    done

# Refresh all translated crates, including dependants of changed libraries.
mir: toolchain
    snek prove --write
    ./scripts/materialize.sh
    bws exec -e SNEK_R2_ENDPOINT -e SNEK_R2_BUCKET -e SNEK_R2_ACCESS_KEY_ID -e SNEK_R2_SECRET_ACCESS_KEY -- snek upload

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo clippy --package kixel --bins -- -D warnings

test:
    cargo test --workspace --all-features

release-sign-smoke:
    ./scripts/test-release-sign.sh

# Update all moq-dev/moq crates together. If kio's revision changes, update its
# `outputHashes` entry in flake.nix, then run `nix build .#kixel --no-link` to verify it.
moq-bump:
    cargo update -p kio -p kixel-net -p kuic-sock -p moq-auth -p moq-crypto -p moq-json -p moq-net -p moq-relay -p moq-stats -p moq-tokio
    @echo 'Verify any changed kio revision has a matching flake.nix outputHashes entry with: nix build .#kixel --no-link'
