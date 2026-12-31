# [S] Report node relay totals upstream for kixel.ai Mesh

## Goal

When running with `--control`, publish each `kixel` node's aggregate relay
stats (`totals.json` via `moq_stats`'s `Observer`) as a lazy broadcast at
`.kixel/node/<node id>` beneath the uplink's `root`, counting cluster links in
their own `cluster.tier` so viewer counts reflect local clients only and zero
stats traffic flows upstream while nobody is subscribed.

Non-goals: publishing per-path traffic or session labels upstream (would leak
local-only broadcast names to project subscribers); adding an HTTP stats push
timer or duplicate counter layer; or splitting upstream and peer links into
separate tiers (requires upstream `moq-relay` per-link tier support).

## Plan

Decided 2026-12-30 with the maintainer (`/quest-plan`, 24h audit follow-up):

- **Track upstream node totals reporting as a dedicated `[S]` `m1` quest gated
  on [control-client.md](/quest/m1/control-client.md).** ✅ Keeps
  `control-client.md` focused on enrollment, snapshot sync, and revocation
  while giving issue #4 a clear owner for the `kixel.ai` Mesh dashboard
  (rejected: folding into `control-client.md`; leaving issue #4 unowned).

Implementation guidance:

1. **Lazy aggregate stats broadcast:**
   - When `--control` is enabled, observe the embedded `moq-relay`'s drained
     stats reports via `moq_stats`'s `Observer` and publish a single broadcast
     at `.kixel/node/<node id>` (using the node's own `id` from the control
     snapshot in [control-client.md](/quest/m1/control-client.md)) beneath the
     uplink `root` carrying one `totals.json` track in the relay stats format
     (traffic in, traffic out, and viewer totals).
   - Never leak per-path traffic breakdowns or session labels upstream: if
     enabling `Observer` requires `stats.mode = "full"` (which also publishes
     `.stats/node/<node>` on the cluster origin), explicitly exclude `.stats`
     from uplink and peer exports so even an empty-root uplink cannot discover
     or subscribe to per-path stats.
   - Keep publication demand-driven (zero subscribers = zero upstream traffic).
2. **Viewer-count isolation and scoped publish grants:**
   - Configure `cluster.tier` on the embedded relay so cluster peer and
     upstream links are accounted under their own tier and default-tier
     `sessions.subscribers` counts local clients only.
   - Rely on the control panel's uplink token granting `publish` only for
     `.kixel/node/<node id>` on top of any configured scopes so a cache-only
     node still cannot publish other paths or another node's report.

Tests: integration test with two peered `kixel` nodes and one upstream
(including a case with an empty uplink `root` and default exports) verifying:
with one local viewer on each node, both report viewer count `1`; the upstream
observes only `.kixel/node/<node id>` / `totals.json` (never `.stats` or any
local broadcast path); nothing is transmitted upstream when unsubscribed; and a
cache-only node's token cannot publish another node's report. Plus `just check`.

## Required

- [Connect kixel nodes to the kixel.ai control panel](/quest/m1/control-client.md) - supplies `--control`, node ID, and scoped uplink token

## Closes

- [#4](https://github.com/kixel-ai/kixel/issues/4) - report node relay totals upstream for kixel.ai Mesh
