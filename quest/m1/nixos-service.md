# [S] Add NixOS services.kixel module and VM boot check

## Goal

Add `nixosModules.default` (`services.kixel`) and a Linux NixOS VM check
(`checks.nixos`) to `flake.nix` so operators can run the real long-running
`kixel` cache/proxy daemon declaratively under an unprivileged systemd service.

Non-goals: cloud-provider OpenTofu/Terraform modules, GPU worker pools, or
non-core bridge units.

## Plan

Split out of [nix-and-oci.md](/quest/m0/nix-and-oci.md) so `services.kixel`
targets the real daemon CLI and `--config` format landed in
[in-network-cache.md](/quest/m1/in-network-cache.md) rather than a stub.

Implementation guidance:

1. **NixOS module (`nix/nixos.nix`, exported as `nixosModules.default`):**
   - Declares `services.kixel` options matching the real `kixel` config file
     and flags (`configFile`, `environmentFile` / token file paths — never
     placing secrets on the command line or in the Nix store).
   - Runs as a dedicated unprivileged `kixel` user with systemd hardening
     (`NoNewPrivileges`, `ProtectSystem = "strict"`, state directory for
     optional control snapshots).
2. **VM check (`nix/test.nix`, exported as `checks.nixos`):**
   - Boots a NixOS VM running `services.kixel` with a real test config and
     verifies the daemon stays up and serves local MoQ traffic cleanly.

Tests: `nix flake check` (Linux) passes `checks.nixos`.

## Required

- [Add Nix flake and OCI release pipeline](/quest/m0/nix-and-oci.md) - provides `flake.nix` and `packages.kixel`
- [In-network MoQ cache, local fan-out, and static peering](/quest/m1/in-network-cache.md) - provides the real long-running node binary and `--config` schema
