//! Report this node's relay totals beneath each uplink's root.
//!
//! The relay already counts sessions and traffic. This drains those counters
//! and serves their per-tier sums, never a path or session label, and encodes
//! nothing until somebody subscribes.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use moq_json::snapshot;
use moq_net::{
    Path, Timescale, Timestamp, broadcast, origin,
    stats::{Registry, Role},
    track,
};
use moq_stats::{TOTALS_TRACK, TotalsFrame};

/// The drain and publish cadence every moq-stats publisher defaults to.
pub(super) const INTERVAL: Duration = Duration::from_secs(1);

/// The report's path beneath an uplink root, the one the panel's token grants.
/// Refuse a name no origin publishes here, where it invalidates the snapshot
/// that carried it, rather than stop a running node.
pub(super) fn path(root: &str, id: &str) -> Result<Path> {
    let node = Path::new(".kixel/node")?.join(&Path::new(id)?)?;
    let path = Path::new(root)?.join(&node)?;
    ensure!(
        path.parts()
            .all(|part| kixel_control::valid_component(part.as_bytes())),
        "uplink root and node id cannot name a report"
    );
    ensure!(
        !path.as_str().contains(|c: char| c == '*' || c.is_control()),
        "uplink root and node id cannot name a report"
    );
    Ok(path)
}

/// Count by tier alone. Zero entries per prefix folds every broadcast into one
/// row, so the registry never retains a local name that a report could leak.
pub(super) fn registry() -> Registry {
    Registry::new(moq_net::stats::Config::new().with_max_entries_per_prefix(0))
}

struct Report {
    // Dropping the route retracts the report.
    _route: origin::Route,
    demand: broadcast::Demand,
    totals: snapshot::Producer<TotalsFrame>,
}

impl Report {
    fn new(origin: &origin::Producer, path: &Path) -> Result<Self> {
        let route = origin.route(path.clone(), origin::RouteOptions::hidden())?;
        let info = track::Info::default()
            .with_timescale(Timescale::MILLI)
            .with_compression(track::Compression::Deflate);
        let track = route
            .broadcast()
            .create_track(TOTALS_TRACK, info)
            .context("node report already has totals")?;
        // Whole snapshots are tiny and let an old group go at once, while
        // deltas would keep one growing for as long as a dashboard watches.
        let totals = snapshot::Producer::new(track, snapshot::Config::default().with_deltas(false));
        let demand = route.broadcast().demand();
        route.announce()?;
        Ok(Self {
            _route: route,
            demand,
            totals,
        })
    }
}

/// The reports of one relay generation.
#[derive(Clone)]
pub(super) struct Reporter {
    origin: origin::Producer,
    registry: Registry,
    reports: Arc<Mutex<BTreeMap<Path, Report>>>,
}

impl Reporter {
    pub fn new(origin: origin::Producer, registry: Registry) -> Self {
        Self {
            origin,
            registry,
            reports: Default::default(),
        }
    }

    /// Report at exactly `paths`. A path that stays keeps its broadcast, so a
    /// token refresh never interrupts a reader.
    pub fn replace(&self, paths: &BTreeSet<Path>) -> Result<()> {
        let mut reports = self.reports.lock().expect("reports poisoned");
        reports.retain(|path, _| paths.contains(path));
        for path in paths {
            if !reports.contains_key(path) {
                reports.insert(path.clone(), Report::new(&self.origin, path)?);
            }
        }
        Ok(())
    }

    /// End every report, releasing its readers.
    pub fn retire(&self) {
        self.reports.lock().expect("reports poisoned").clear();
    }

    /// Drain the registry, which must happen regularly even while nobody
    /// reads, and publish what somebody does.
    pub async fn run(self) -> Result<std::convert::Infallible> {
        let mut ticker = kio::clock::interval(INTERVAL);
        ticker.set_missed_tick_behavior(kio::clock::MissedTickBehavior::Delay);
        let mut drained = Default::default();
        loop {
            ticker.tick().await;
            let now = kio::clock::now();
            self.registry.report(&mut drained, now);
            self.publish(now)?;
        }
    }

    pub(super) fn publish(&self, now: kio::clock::Instant) -> Result<()> {
        let mut reports = self.reports.lock().expect("reports poisoned");
        let mut frame = None;
        for report in reports.values_mut().filter(|r| r.demand.wanted()) {
            let frame = frame.get_or_insert_with(|| totals(&self.registry));
            report.totals.update(frame, timestamp(now)?)?;
        }
        Ok(())
    }
}

/// Group keys are wall milliseconds on the process's steady clock, as on every
/// relay stats track, so a wall-clock correction never moves them backwards.
fn timestamp(now: kio::clock::Instant) -> Result<Timestamp> {
    let (start, wall) = kio::clock::origin();
    let origin = wall
        .saturating_duration_since(moq_net::clock::EPOCH)
        .as_millis()
        .try_into()?;
    let elapsed = now
        .saturating_duration_since(start)
        .as_millis()
        .try_into()?;
    let millis = kixel_control::timestamp_millis(origin, elapsed);
    Ok(Timestamp::from_millis(millis.try_into()?)?)
}

fn totals(registry: &Registry) -> TotalsFrame {
    let snapshot = registry.snapshot();
    let mut frame = TotalsFrame::new();
    for (tier, role, traffic) in snapshot.traffic() {
        let totals = frame.entry(tier.as_str().to_owned()).or_default();
        if kixel_control::role_slot(matches!(role, Role::Publisher)) == 0 {
            totals.publisher = traffic;
        } else {
            totals.subscriber = traffic;
        }
    }
    for (tier, sessions) in snapshot.sessions() {
        frame.entry(tier.as_str().to_owned()).or_default().sessions = sessions;
    }
    frame
}
