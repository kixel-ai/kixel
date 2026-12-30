set shell := ["bash", "-euo", "pipefail", "-c"]

check: fmt clippy test

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace --all-features

moq-bump:
    cargo update --git https://github.com/moq-dev/moq.git
