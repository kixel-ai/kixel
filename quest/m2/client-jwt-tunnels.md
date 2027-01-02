# [S] Authorize client JWT dial and accept scopes for direct kixel-net tunnels

## Goal

Wire directional `dial` and `accept` prefix grants from `moq_auth::Permissions`
into local client JWT admission in `rattle/kixel_policy` (when
`rules.kixel` is true), update `Cargo.lock` to the `moq-dev/moq` revision
carrying `moq-dev/moq#14847`, and verify end to end that local JWT-authenticated
clients can `DIAL`/`ACCEPT` `kixel-net` streams and datagrams across peered
`kixel` nodes and upstreams with strict directional prefix isolation.

Non-goals: changing mTLS peer tunnel grants (already wired in
`rattle/kixel_policy/src/engine.rt`); adding static CLI flags for client tunnel
scopes; or permitting client tunnels when `kixel.enabled = false` or the
control panel sends `kixel: false`.

## Plan

Decided 2027-01-01 with the maintainer (`/quest-plan`, vision audit):

- **Add a dedicated `[S]` `m2` quest for client JWT `dial`/`accept`
  authorization, waiting on `moq-dev/moq#14847`.** ✅ Today
  `crates/kixel/src/policy.rs` grants JWT clients `publish`, `subscribe`,
  `push`, and `listen`, but never `dial` or `accept` — blocking local apps and
  SDK clients from using `1:1` `kixel-net` tunnels/flows directly instead of
  only through static node `--expose`/`--dial` TCP/UDP proxies (rejected:
  deferring indefinitely without a quest).

Implementation guidance:

1. **Bump `moq-dev/moq` crates (`Cargo.lock`, `flake.nix` if `kio` changes):**
   - Run `just moq-bump` once `moq-dev/moq#14847` lands and verify
     `nix build .#kixel --no-link` if `kio`'s git revision changes.
2. **Wire `dial` and `accept` into client JWT grants**
   - Pass the verified claims through `verified` in `crates/kixel/src/policy.rs`
     to `Claims` in `rattle/kixel_policy/src/client.rt`. In `project`, rebase
     each direction independently and gate both alongside `push` and `listen`.
   - Update `Client` in `rattle/kixel_policy/specs/Lib.antt` to bound these
     grants by their own claims. Keep the proof that all four directions
     are empty when kixel is disabled. Regenerate with `just mir`.
   - Preserve strict isolation: `publish`/`subscribe` and `push`/`listen` must
     never imply `dial`/`accept`, and client JWTs must never grant `Link::Peer`
     or bypass peer/upstream link scopes.
3. **End-to-end and refusal verification (`crates/kixel/src/`):**
   - Update unit/property tests in `crates/kixel/src/policy/test.rs` to assert
     `dial`/`accept` propagation when `kixel == true`, empty grants when
     `kixel == false` or omitted in claims, and non-overlap with
     `publish`/`subscribe`/`push`/`listen`.
   - Add real-node end-to-end tests exercising a local JWT-authenticated client
     opening both a `kixel-net` stream tunnel (`DIAL`/`ACCEPT`) and datagram
     flow across:
     - two mTLS-peered `kixel` nodes (allowed path, unauthorized path,
       wrong-direction grant, and `kixel = false`); and
     - a token-authenticated upstream link (`with_upstream(true)`), verifying
       routing succeeds inside the intersection of the client JWT and the
       upstream link's configured `dial`/`accept` prefixes and is refused when
       a client JWT with a broader grant targets a path outside the upstream
       link's scope.
   - Verify each refusal test fails if its guard is removed.

Tests: `just ci`, `nix build .#kixel --no-link`, and native Linux
`nix flake check` (when `Cargo.lock` or `flake.nix` changes).

## Hosts

- linux - `nix flake check` runs the KVM NixOS VM test after bumping `Cargo.lock`
- nix - verifies `nix build .#kixel --no-link` and `nix flake check`

## Waiting

- moq-dev/moq: [moq-dev/moq#14847](https://github.com/moq-dev/moq/issues/14847) adds directional `dial` and `accept` prefix grants to `moq_auth::Claims`, `Scope`, and `Permissions`. Check: `moq_auth::Permissions` on `moq-dev/moq` `main` exposes `dial` and `accept` fields.

## Related

- [Graduate kixel off moq-dev/moq git-main pins onto stable crates.io releases](/quest/m2/stable-moq-deps.md) - consumes the stabilized `moq-auth` API
