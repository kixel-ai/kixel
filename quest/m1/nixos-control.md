# [M] Simplify services.kixel NixOS module and support control enrollment

## Goal

Simplify the `services.kixel` NixOS module pre-`v0.1.0` from 13 mirrored static
CLI options to a small, drift-proof TOML + control surface (`configFile`,
`settings`, `control`, `controlTokenFile`, `environmentFile`, `extraArgs`), fix
systemd `ExecStart` escaping and `/nix/store/` secret guards, wire `kixel.ai`
control enrollment and private persistent state (`/var/lib/kixel` via
`XDG_STATE_HOME=/var/lib` and `StateDirectoryMode = "0700"`), and verify both
static and control modes end to end in the NixOS VM check.

Non-goals: duplicating PR #29's Rust control-client contract failure matrix in
KVM; keeping legacy individual CLI-mirror options (`listen`, `authKey`,
`peers`, etc.) as compatibility shims pre-`v0.1.0`; or adding non-systemd
service managers.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-import`):

- **Track as a dedicated `m1` quest (PR #29 has now landed `--control`,
  `--control-token-file`, and `XDG_STATE_HOME` state handling).** ✅ Keeps
  PR #29 focused on the Rust control client while giving issue #31 a clear
  owner (rejected: fixing directly before PR #29 merges; folding into
  already-reviewed PR #29; closing #31).
- **Name the control options `services.kixel.control` and
  `services.kixel.controlTokenFile` (`types.nullOr types.str`, never
  `types.path`).** ✅ Matches `--control` / `--control-token-file` while
  preventing Nix store copies of secrets (rejected: `controlUrl`).
- **Deliver `services.kixel.controlTokenFile` via systemd `LoadCredential`.** ✅
  Passing `LoadCredential = [ "control-token:${cfg.controlTokenFile}" ]` and
  `--control-token-file` pointing at the systemd credential path (e.g.
  `/run/credentials/kixel.service/control-token`) works out of the box with
  root-owned `0400` sops-nix/agenix secrets without chowning to `kixel`,
  because `Control::new` reads `--control-token-file` once at startup;
  `environmentFile` (`KIXEL_CONTROL_TOKEN`) stays supported as an alternative
  (rejected: passing `--control-token-file <path>` directly and requiring
  `kixel` user read access).
- **Keep the NixOS VM test focused on NixOS-layer integration in
  `nix/test.nix`.** ✅ Preserves static-mode VM coverage and adds a control-mode
  NixOS VM test covering enrollment, private `0700`/`0600` state files, MoQ
  pub/sub with control-delivered `auth_keys`, restart from cached state while
  the mock control server is stopped, and secret non-leakage (rejected:
  re-implementing PR #29's Rust control-client failure matrix in KVM).

Decided 2027-01-01 with the maintainer (`/quest-plan`, audit follow-up —
supersedes the earlier decision to keep the 13 static CLI-mirror options and
leave this quest off `v0.1.0`):

- **Simplify `services.kixel` pre-`v0.1.0` to `configFile`/`settings` (TOML) +
  `control`/`controlTokenFile`/`environmentFile`/`extraArgs`, fix systemd
  escaping and `/nix/store/` secret guards, and gate
  [release-v0-1-0.md](/quest/m1/release-v0-1-0.md) so `v0.1.0` ships the clean
  module API.** ✅ Eliminates ongoing option drift against `cli.rs` (already
  missing `--expose`/`--dial`/`--allow-non-loopback`) and avoids cementing a
  9-option mutual-exclusion assertion matrix (rejected: keeping the 13
  individual CLI-mirror options; leaving `nix/nixos.nix` unchanged).

Implementation guidance:

1. **Simplified NixOS module (`nix/nixos.nix`):**
   - Replace the 13 mirrored static CLI options (`listen`, `listenCert`,
     `listenKey`, `clusterListen`, `authKey`, `meshCA`, `peerCert`, `peerKey`,
     `tokenFile`, `kixel`, `upstreams`, `peers`, `revokedCerts`) with:
     - `enable` (`mkEnableOption`),
     - `package` defaulting to `self.packages.${pkgs.stdenv.hostPlatform.system}.kixel`
       (replacing deprecated `pkgs.system`),
     - `configFile` (`types.nullOr types.str`, default `null` — runtime-managed
       TOML file outside `/nix/store/`),
     - `settings` (freeform TOML attrset via `(pkgs.formats.toml {}).type`,
       default `{}` — declarative non-secret TOML rendered into `/nix/store` and
       passed via `--config` when non-empty; mutually exclusive with
       `configFile`),
     - `control` (`types.nullOr types.str`, default `null`),
     - `controlTokenFile` (`types.nullOr types.str`, default `null`),
     - `environmentFile` (`types.nullOr types.str`, default `null`),
     - `extraArgs` (`types.listOf types.str`, default `[]`).
   - Build `ExecStart` with `utils.escapeSystemdExecArgs` (nixpkgs's `utils`
     module argument) instead of POSIX `lib.escapeShellArgs` so `%` specifiers
     and quotes follow systemd's exact grammar.
   - When `controlTokenFile != null`, wire
     `serviceConfig.LoadCredential = [ "control-token:${cfg.controlTokenFile}" ]`
     and pass `--control-token-file /run/credentials/kixel.service/control-token`
     (avoiding `%d` escaping ambiguity under `escapeSystemdExecArgs`, and
     verifying exact credential resolution live in the VM).
   - Add NixOS eval assertions:
     - `configFile` and `settings != {}` are mutually exclusive.
     - `configFile`, `controlTokenFile`, and `environmentFile` (when non-null)
       must be absolute paths (`lib.hasPrefix "/"`) and must not start with
       `/nix/store/`.
     - `controlTokenFile` requires `control != null`.
     - Recursively guard secret file keys in `settings` (`peer_key`,
       `token_file`, `listen.tls.key`, `cluster.listen.key`, `connect.tls.key`,
       and per-endpoint `token_file` in `upstream`/`peer`) against both Nix
       path values (`builtins.isPath`, which would copy the private key or
       token into the world-readable `/nix/store/`) and `/nix/store/` strings.
   - Set `systemd.services.kixel.environment.XDG_STATE_HOME = "/var/lib"` and
     `systemd.services.kixel.serviceConfig.StateDirectoryMode = "0700"`,
     preserving `StateDirectory = "kixel"`, `WorkingDirectory = "/var/lib/kixel"`,
     `ProtectSystem = "strict"`, `ProtectHome = true`, and the existing systemd
     hardening options.
2. **NixOS VM tests (`nix/test.nix`) and mock control helper
   (`crates/kixel-test-client`):**
   - Update the existing static-mode VM test to use the simplified module API
     (`configFile` or `settings`, verifying `kixel` starts and passes pub/sub).
   - Add a lightweight mock control subcommand in `crates/kixel-test-client`
     (reusing crates already in `Cargo.lock`) serving the loopback HTTP
     control endpoint
     (`http://127.0.0.1:<port>/v1/projects/<p>/sites/<s>/nodes/<n>`).
   - Add a control-mode NixOS VM test using:
     - a root-owned `0400` token file (proving `LoadCredential` works without
       chowning to `kixel`),
     - `settings` configuring public `[listen.tls]` (`cert`/`key` paths under
       `/etc`) and private-IP `cluster_listen` (e.g. `eth1`
       `192.168.1.1:<port>`, because `State::csr()` rejects loopback
       `127.0.0.1` and unspecified `0.0.0.0`), and
     - `services.kixel.control` + `services.kixel.controlTokenFile` pointed at
       the loopback HTTP mock control server.
   - Verify end to end in the VM:
     - initial enrollment succeeds (`kixel.service` becomes active and opens
       its listener port);
     - `/var/lib/kixel` and `/var/lib/kixel/<hash>/` have mode `0700`, and
       `key.pem` and `snapshot.json` have mode `0600`;
     - local MoQ publish/subscribe succeeds using control-delivered `auth_keys`;
     - restarting `kixel.service` while the mock control server is stopped
       re-opens the listener port and passes a second `kixel-test-client run`
       from cached state; and
     - the control token does not appear in the generated systemd unit file,
       `/proc/<pid>/cmdline`, or journal logs.
   - Add a Nix flake check evaluating invalid `services.kixel` configurations
     and asserting that evaluation fails for each guard (`configFile` +
     `settings` together, `/nix/store/` on `configFile` / `controlTokenFile` /
     `environmentFile`, relative paths, `controlTokenFile` without `control`,
     and Nix path values or `/nix/store/` strings on secret keys inside
     `settings` such as `peer_key`, `token_file`, `listen.tls.key`,
     `cluster.listen.key`, `connect.tls.key`, and per-endpoint `token_file`),
     verifying each test fails if its guard is removed.

Tests: `nix build .#kixel --no-link`, native Linux `nix flake check`, and
`just ci` (if Rust changes).

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Related

- [Exercise QUIC/TLS in NixOS VM check, clean Nix leftovers, and modularize integration tests](/quest/m1/nix-and-test-hardening.md) - shares `nix/test.nix` and `crates/kixel-test-client`

## Closes

- [#31](https://github.com/kixel-ai/kixel/issues/31) - support control enrollment and persistent state in the NixOS module
