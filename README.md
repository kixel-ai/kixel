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
for IPv6. The cluster listener binds all interfaces in that family, and
`[::]` also accepts IPv4. The node advertises one active RFC 1918, CGNAT
(`100.64.0.0/10`) or IPv6 ULA address.
If several qualify, the OS route must select one of them. If none qualify or
the choice is ambiguous, startup fails. A lone container bridge or VPN address
qualifies even if peers cannot reach it. Set an explicit private IP to select
a particular interface.

The node generates its own mesh key. On a wildcard bind, it checks for address
changes every five seconds and requests a new certificate without restarting
the public listener or local proxies. During a temporary loss of address or
ambiguous route it keeps its last verified identity and policy and continues
checking. If ambiguity persists, the certificate can expire. Pin an explicit
private IP in that case. Offline startup requires the cached certificate to
match the currently selected IP.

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
path. Control mode therefore refuses `[stats]` and `cluster.tier` settings.

Keep `$XDG_STATE_HOME/kixel` (by default `~/.local/state/kixel`) on private,
persistent storage. Each control URL has its own directory with the private
key, certificate and last validated policy, including upstream credentials and
revocations. If the panel is unreachable or sends an invalid snapshot, the
node keeps the last verified policy and reconnects with backoff. It logs and
discards the entire invalid update. Existing grants keep their deadlines.
New revocations take effect when a valid snapshot arrives. A restart in
these conditions requires a verified cached policy and a valid cached mesh
identity. At startup, the node treats HTTP 408, 429 and server errors as
outages. Other HTTP refusals prevent startup even with a cache.

On first use, the node migrates `identity.json` to a file named by the
digest of `leaf.pem`. Replacing the PEM commits the pair together. To roll
back to a version that expects `identity.json`, reconnect to the panel for
enrollment and use an explicit private IP.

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

In static mode `--peer URL,cert=HASH` and TOML `cert_hashes` restrict both
inbound and outbound mTLS to the listed, unrevoked SHA-256 leaf hashes. TLS
still verifies the certificate chain and server name.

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
netlink sockets so the node can enumerate interface addresses. The service
has no permission to change addresses or routes.

`settings` holds any TOML option and is rendered into the world-readable Nix
store. Name secrets there by absolute path outside the store. To manage the
TOML yourself, set `configFile` instead. `extraArgs` adds command-line flags.

systemd reads `controlTokenFile` as root, so the `kixel` user needs no access
to it. Restart the service after replacing it. An `environmentFile` that sets
`KIXEL_CONTROL_TOKEN` also works. The `kixel` user must be able to read every
file named in `settings`. Node state stays in `/var/lib/kixel`, which only that
user can read.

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
