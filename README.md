# kixel

**The next HTTP is live.** Open-source live-networking layer on [MoQ](https://moq.dev) for everything beyond upstream `moq-transport`: **Tailscale that fans out**, plus a drop-in in-network cache for [kixel.ai](https://kixel.ai).

See [VISION.md](VISION.md) for architecture, scope, and non-goals.

## Connecting a node

Use the full node URL from kixel.ai. Keep its control token in a private file
or set `KIXEL_CONTROL_TOKEN`. The file takes precedence.

```sh
kixel --control "$CONTROL_URL" --control-token-file ./control.token \
  --cluster-listen 10.0.0.8:4443 \
  --listen 0.0.0.0:4433 --listen-cert ./public.pem --listen-key ./public.key
```

Use a fixed, nonzero UDP port for `--cluster-listen`. An explicit private IP
pins both the listener and certificate to that address. For DHCP, use
`--cluster-listen 0.0.0.0:4443` for IPv4 or `--cluster-listen '[::]:4443'`
for IPv6. The cluster listener binds all interfaces in that family; in control
mode, `--cluster-listen '[::]:4443'` enrolls an IPv6 ULA IP SAN, so IPv4 peers
cannot satisfy mTLS SAN verification even when the dual-stack socket accepts IPv4
packets. The node advertises one active RFC 1918, CGNAT (`100.64.0.0/10`) or
IPv6 ULA address.
If an active private address carries the OS default route, it wins even if that
interface is a bridge (such as `br0` or `vmbr0`), and a full-tunnel VPN route
wins when multiple private addresses qualify. Otherwise wildcard fallback
ignores local software and container bridges (such as `docker0`, `br-*`,
`virbr*`, `cni*`, `podman*` on Linux or `bridge*` on macOS) while keeping
physical LAN and VPN/mesh interfaces (such as Tailscale or WireGuard) eligible.
If none qualify, only local bridges remain, or multiple non-bridge private
addresses remain, startup fails loudly. Set an explicit private IP on
`--cluster-listen` to select a particular interface.

The node generates its own mesh key and logs the selected IP and interface on
startup and renewal. On a wildcard bind, it watches OS address, link, and route
change notifications (`NETLINK_ROUTE` on Linux, `PF_ROUTE` on macOS) instead of
polling and requests a new certificate as soon as the address changes, without
restarting the public listener or local proxies. While running, if no default
route selects a private address, an already-enrolled address that remains up on
its enrolled interface keeps renewing even when another private interface (such
as a container bridge) appears or a default-route bridge temporarily loses its
route. If the enrolled address disappears or moves to another interface without
a selecting default route, the node keeps its last verified identity and policy
and waits for the next OS network change; pin an explicit private IP if
ambiguity persists. Offline startup requires the cached certificate to match the
currently selected IP.

The public listener keeps its separate TLS identity
and authenticates local clients with project JWTs. Control mode replaces
static peers, upstreams, mesh credentials, auth keys and the tunnel switch.
When the panel disables tunnels, running proxies close and new starts with
`--dial` or `--expose` fail.

Under each uplink's root, the node offers its relay totals as the hidden
broadcast `.kixel/node/<node id>`, with one `totals.json` track in the relay
stats format. Peer and uplink links count under the `cluster` tier, so the
default tier counts local clients only. Totals restart from zero with the
relay and carry no broadcast name or session label. The node sends them only
while someone is subscribed, and only if its uplink token may publish that
path. A wildcard publish grant no longer covers hidden reports. Name
`.kixel/node/<node id>` explicitly without a covering wildcard, or scope the
token root to the report path. Control mode refuses `[stats]` and
`cluster.tier` settings.

The node strips explicit subscribe prefixes containing a `.kixel` segment
from client JWTs and mTLS peer grants. A reserved root clears all subscriptions.
Wildcard clients and mTLS peers can still read these reports.

Revocation overrides the mesh CA bundle. A peer link that might have used a
revoked issuer must reconnect, which can reset its tunnels. When the last
trusted CA disappears the node drains and restarts the relay without mesh
peering or uplinks, including uplinks with public certificates. Restoring
trust restarts the relay again. Both transitions interrupt public sessions
and local proxies. Offline startup requires a leaf trusted by the snapshot.

Keep `$XDG_STATE_HOME/kixel` (by default `~/.local/state/kixel`) on private,
persistent storage. Each control URL has its own directory with the private
key, certificate and last validated policy, including upstream credentials and
revocations. If the panel is unreachable or sends an invalid snapshot, the
node keeps the last verified policy and reconnects with backoff. It logs and
discards the entire invalid update. Existing grants keep their deadlines.
The node saves each verified policy before checking local transports. A
disabled transport stops the online update. On offline startup the node
skips outbound links that need a disabled transport and applies the latest
policy to all other links and incoming connections. It never borrows grants
from an older snapshot. Offline startup requires a verified cached policy
and a valid cached mesh identity. At startup, the node treats HTTP 408, 429
and server errors as outages. Other HTTP refusals prevent startup even with
a cache.

While running, the node stops on HTTP 401 or 403 from either control
endpoint. For other refusals, including redirects, it logs the status and
retries with backoff. A refusal never extends a grant, pin or certificate.

The node retries failed renewals without replacing its verified identity.
When a new mesh CA bundle removes the node's issuer, the node applies the
revocations immediately and requests a new certificate. Keep old and new CAs
in the bundle during routine rotation to preserve connectivity.

Use short-lived client JWTs. Removing a project verification key blocks new
admissions and refreshes signed by that key. Existing client grants last until
expiry or disconnect. Peer certificate revocation closes live mesh sessions.

### NixOS

The flake's `nixosModules.default` runs the node as a sandboxed service:

```nix
services.kixel = {
  enable = true;
  control = "https://<control-host>/v1/projects/<project>/sites/<site>/nodes/<node>";
  controlTokenFile = "/run/secrets/kixel-control-token";
  settings = {
    cluster_listen = "10.0.0.8:4443";
    listen.bind = "0.0.0.0:4433";
    listen.tls.cert = "/run/secrets/kixel-public.pem";
    listen.tls.key = "/run/secrets/kixel-public.key";
  };
};
```

For DHCP, set `settings.cluster_listen = "0.0.0.0:4443";` or use
`"[::]:4443"`. With `services.kixel.control` set, the sandbox permits
netlink sockets so the node can enumerate interface addresses and watch for
address, link, and route changes. The service has no permission to change
addresses or routes.

`settings` holds any TOML option and is rendered into the world-readable Nix
store. Name secrets there by absolute path outside the store. To manage the
TOML yourself, set `configFile` instead. `extraArgs` adds command-line flags.

systemd reads `controlTokenFile` as root, so the `kixel` user needs no access
to it. Restart the service after replacing it. An `environmentFile` that sets
`KIXEL_CONTROL_TOKEN` also works. The `kixel` user must be able to read every
file named in `settings`. Node state stays in `/var/lib/kixel`, which only that
user can read.

## Static mode

In static mode, `--peer URL,cert=HASH` and TOML `cert_hashes` restrict both
inbound and outbound mTLS to the listed, unrevoked SHA-256 leaf hashes. TLS
still verifies the certificate chain and server name.

## UDP bursts

A UDP dial opens a flow for each local source address and port. Until
the destination accepts, the proxy keeps the first two datagrams in order
and drops later arrivals. If the first burst matters, wait for a reply
before sending it. A flow expires after 60 seconds of inactivity.

Once accepted, UDP remains best effort. A burst can fill the flow even
in a single batched receive. Under pressure the relay discards older
packets without a per-packet warning. For peer links, the existing
`buffer` setting under `[kixel.peer]` defaults to 64 KiB per direction,
including packet bookkeeping. Increasing it allows larger bursts at the
cost of extra memory and potentially older queued data.

## Environment

`KIXEL_TOKEN_FILE` sets `--token-file`, and an empty value counts as unset.
`KIXEL_CONTROL_TOKEN` holds the control token itself. To catch typos, the node
refuses to start when it finds any other `KIXEL_*` variable, except the
installer's `KIXEL_INSTALL_DIR`.

Kubernetes injects variables such as `KIXEL_SERVICE_HOST` and `KIXEL_PORT` into
pods that share a namespace with a Service named `kixel` or `kixel-*`. Set
`enableServiceLinks: false` in the pod spec to keep them out.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
