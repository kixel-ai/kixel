# m0: repository scaffolding and packaging

## Goal

Stand up a clean, fast Rust workspace for `kixel` pinned to `moq-dev/moq` via
Cargo git dependencies, with `justfile`, `quest.toml`, CI, Nix flake, and OCI
release packaging ready from day one (the NixOS `services.kixel` module follows
in [m1](/quest/m1/nixos-service.md) once the long-running node exists).
