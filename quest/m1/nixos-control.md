# [S] Support control enrollment and persistent state in the NixOS module

## Goal

Expose `kixel.ai` control enrollment and private persistent state
(`/var/lib/kixel` via `XDG_STATE_HOME=/var/lib` and
`StateDirectoryMode = "0700"`) in the `services.kixel` NixOS module without
leaking secrets into the Nix store or weakening the systemd sandbox, and verify
live enrollment and cached-state restart end to end in the NixOS VM check.

Non-goals: duplicating PR #29's Rust control-client contract failure matrix in
KVM; converting existing `listenKey`, `peerKey`, or `tokenFile` options to
`LoadCredential`; or blocking `v0.1.0`.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-import`):

- **Track as a dedicated `[S]` `m1` quest gated on
  [control-client.md](/quest/m1/control-client.md).** ✅ Keeps PR #29 focused on
  the Rust control client while giving issue #31 a clear owner once `--control`
  lands (rejected: fixing directly before PR #29 merges; folding into
  already-reviewed PR #29; closing #31).
- **Name the public NixOS options `services.kixel.control` and
  `services.kixel.controlTokenFile` (`types.nullOr types.str`, never
  `types.path`).** ✅ Matches `--control` / `--control-token-file` and the
  module's existing camelCase string options while preventing Nix store copies
  of secrets (rejected: `controlUrl`).
- **Deliver `services.kixel.controlTokenFile` via systemd `LoadCredential`.** ✅
  Passing `LoadCredential = [ "control-token:${cfg.controlTokenFile}" ]` and
  `--control-token-file` pointing at the systemd credential path (e.g.
  `/run/credentials/kixel.service/control-token` or `%d/control-token`) works
  out of the box with root-owned `0400` sops-nix/agenix secrets without
  chowning to `kixel`, because `Control::new` reads `--control-token-file` once
  at startup; `environmentFile` (`KIXEL_CONTROL_TOKEN`) stays supported as an
  alternative (rejected: passing `--control-token-file <path>` directly and
  requiring `kixel` user read access).
- **Keep the NixOS VM test focused on NixOS-layer integration in
  `nix/test.nix`.** ✅ Preserves the existing static-mode VM test and adds a
  control-mode NixOS VM test covering enrollment, private `0700`/`0600` state
  files, MoQ pub/sub with control-delivered `auth_keys`, restart from cached
  state while the mock control server is stopped, and secret non-leakage
  (rejected: re-implementing PR #29's Rust control-client failure matrix in
  KVM).
- **Keep independent of [release-v0-1-0.md](/quest/m1/release-v0-1-0.md).** ✅
  NixOS control-mode module support does not block cutting `v0.1.0` (rejected:
  adding this quest to `## Required` in `release-v0-1-0.md`).

Implementation guidance:

1. **NixOS module (`nix/nixos.nix`):**
   - Add `services.kixel.control` and `services.kixel.controlTokenFile`
     (`types.nullOr types.str`, default `null`).
   - Wire `--control` and, when `controlTokenFile != null`,
     `serviceConfig.LoadCredential = [ "control-token:${cfg.controlTokenFile}" ]`
     plus `--control-token-file` pointing at the systemd credential path (verify
     exact escaping and resolution with `lib.escapeShellArgs` in the live VM
     test).
   - Add NixOS eval assertions:
     - `controlTokenFile` must be an absolute path (`lib.hasPrefix "/"`) and
       must not start with `/nix/store/`.
     - `controlTokenFile` requires `control != null`.
     - When `control != null`, reject `environmentFile` under `/nix/store/`
       (so `KIXEL_CONTROL_TOKEN` cannot be copied into the Nix store) and
       reject static-only options (`authKey`, `meshCA`, `peerCert`, `peerKey`,
       `tokenFile`, `kixel`, `upstreams`, `peers`, `revokedCerts`) while still
       allowing `configFile`, `listen`, `listenCert`, `listenKey`,
       `clusterListen`, and `environmentFile`.
   - Set `systemd.services.kixel.environment.XDG_STATE_HOME = "/var/lib"` and
     `systemd.services.kixel.serviceConfig.StateDirectoryMode = "0700"`,
     preserving `StateDirectory = "kixel"`, `WorkingDirectory = "/var/lib/kixel"`,
     `ProtectSystem = "strict"`, `ProtectHome = true`, and static mode.
2. **NixOS VM test (`nix/test.nix`) and mock control helper (`crates/kixel-test-client`):**
   - Keep the existing static-mode VM test intact and passing.
   - Add a lightweight mock control subcommand in `crates/kixel-test-client`
     (reusing crates already in `Cargo.lock` once PR #29 merges) serving the
     loopback HTTP control endpoint
     (`http://127.0.0.1:<port>/v1/projects/<p>/sites/<s>/nodes/<n>`).
   - Add a control-mode NixOS VM test using:
     - a root-owned `0400` token file (proving `LoadCredential` works without
       chowning to `kixel`),
     - public `[listen.tls]` (`listenCert`/`listenKey`),
     - a private guest IP on `services.kixel.clusterListen` (e.g. `eth1`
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
       re-opens the listener port (`wait_for_open_port`) and passes a second
       `kixel-test-client run` from cached state; and
     - the control token does not appear in the generated systemd unit file,
       `/proc/<pid>/cmdline`, or journal logs.
   - Add a Nix flake check evaluating invalid `services.kixel` configurations
     and asserting that evaluation fails for each guard (`/nix/store/`
     `controlTokenFile`, `/nix/store/` `environmentFile` under `control`,
     `controlTokenFile` without `control`, and static-only options alongside
     `control`), verifying each test fails if its guard is removed.

Tests: `nix build .#kixel --no-link`, native Linux `nix flake check`, and
`just check` (if Rust changes).

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Required

- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - supplies `--control`, `--control-token-file`, and `XDG_STATE_HOME` state handling

## Closes

- [#31](https://github.com/kixel-ai/kixel/issues/31) - support control enrollment and persistent state in the NixOS module
