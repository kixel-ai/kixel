set shell := ["bash", "-euo", "pipefail", "-c"]

check: fmt clippy test release-sign-smoke

ci: check
    quest check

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
    cargo update -p kio -p kixel-net -p moq-auth -p moq-crypto -p moq-json -p moq-net -p moq-relay -p moq-stats -p moq-tokio
    @echo 'Verify any changed kio revision has a matching flake.nix outputHashes entry with: nix build .#kixel --no-link'
