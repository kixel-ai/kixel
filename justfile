set shell := ["bash", "-euo", "pipefail", "-c"]

check: fmt clippy test

ci: check
    quest check

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace --all-features

moq-bump:
    cargo update -p kixel-net -p moq-auth -p moq-net -p moq-relay -p moq-tokio
