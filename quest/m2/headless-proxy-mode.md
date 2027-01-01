# [S] Support headless mesh and proxy-only mode without a public client listener

## Goal

Allow running `kixel` as a headless mesh peer and/or `1:1` TCP/UDP proxy
sidecar (`--control` or static peers/upstreams plus `--expose`/`--dial`)
without binding a public MoQ client listener or provisioning
`--listen-cert`/`--listen-key`, while failing loud on contradictory public
listener flags or completely idle configurations.

Non-goals: adding ACME or automatic public-TLS certificate issuance; serving
plaintext or unauthenticated public MoQ listeners; or changing default behavior
when `--listen`, `--listen-cert`, `--listen-key`, or `[listen]` is configured.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit):

- **Add a dedicated `[S]` `m2` quest for headless/proxy-only mode, waiting on
  upstream `moq-relay` listener opt-out support.** ✅ Today
  `crates/kixel/src/config.rs` unconditionally requires `[listen.tls]` cert/key
  (or `generate`) because pinned `moq-tokio`'s `listen::Config::serves_quic()`
  falls back to binding `[::]:443` whenever no TCP/Unix stream listener is set.
  Letting robot/VPC `--expose`/`--dial` sidecars run without fabricating an
  unused public TLS cert directly serves [VISION.md](/VISION.md)'s drop-in
  Tailscale-replacement goal (rejected: deferring without a quest; working
  around upstream by binding a throwaway self-signed loopback port).

Implementation guidance:

1. **Adopt upstream `moq-relay` no-public-listener config
   (`crates/kixel/src/config.rs`, `crates/kixel/src/cli.rs`):**
   - Bump `moq-dev/moq` crates once upstream allows disabling the public
     listener without falling back to `DEFAULT_BIND`.
   - When the user configures neither a public listener (`--listen`,
     `[listen]`, `[listen.tcp]`, `[listen.unix]`) nor public TLS
     (`--listen-cert`, `--listen-key`, `[listen.tls]`), disable the public
     listener on `moq_relay::Config` instead of requiring public TLS.
   - Fail loud if:
     - the public listener is disabled and the node has no mesh reachability
       path (`--control`, `--cluster-listen`, at least one peer, or at least
       one upstream) — `--expose` or `--dial` alone must not satisfy this
       check, because a proxy with no mesh link or listener can reach nobody;
     - `--listen-cert`, `--listen-key`, or `--auth-key` is supplied alongside a
       disabled public listener; or
     - a public listener is requested without complete TLS credentials.
2. **Verify control-mode lifecycle without a public listener
   (`crates/kixel/src/control.rs`):**
   - Ensure control enrollment, snapshot updates, graceful generation rebuilds
     (when `kixel` flips `true`/`false`), and cached-state restarts work cleanly
     when `relay.quic_addr()` is `None` (no public client listener).
3. **End-to-end tests and docs (`crates/kixel/src/`, `README.md`):**
   - Add real-node end-to-end tests for both static and `--control` headless
     nodes running TCP/UDP `--expose`/`--dial` proxies with zero public
     listener bound, plus refusal tests for contradictory flags, completely
     empty configs, and `--expose`/`--dial` alone without a mesh path
     (verifying each refusal test fails if its guard is removed).
   - Document the headless `--control` + `--cluster-listen` + `--expose`/`--dial`
     invocation in `README.md`.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check` (when `Cargo.lock` or `flake.nix` changes).

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: `moq-relay` / `moq-tokio` allows disabling the public client listener (`serves_quic() == false` without falling back to `DEFAULT_BIND` `[::]:443` or requiring `listen.tls`) while keeping `cluster.listen` and outbound `cluster.connect` active. Check: `moq-relay`'s `Config` on `moq-dev/moq` `main` can assemble and run a `Relay` with no public client listener and no `listen.tls` configuration.

## Related

- [Auto-detect private LAN IP and re-enroll on DHCP changes](/quest/m2/dynamic-lan-ip.md) - combines with headless mode for zero-boilerplate robot and LAN sidecar deploys
