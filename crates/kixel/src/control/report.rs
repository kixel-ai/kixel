//! Report this node's relay totals beneath each uplink's root.
//!
//! The relay already counts sessions and traffic. This drains those counters
//! and serves their per-tier sums, never a path or session label, and encodes
//! nothing until somebody subscribes.
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use moq_json::snapshot;
use moq_net::{
    Path, Timescale, Timestamp, origin,
    stats::{Registry, Role},
    track,
};
use moq_stats::{TOTALS_TRACK, TotalsFrame};
use tokio::sync::Notify;

use super::api;

/// The drain and publish cadence every moq-stats publisher defaults to.
pub(super) const INTERVAL: Duration = Duration::from_secs(1);

/// The report's path beneath an uplink root, the one the panel's token grants.
/// Refuse a name no origin publishes here, where it invalidates the snapshot
/// that carried it, rather than stop a running node.
pub(super) fn path(root: &str, id: &str) -> Result<Path> {
    let segment = Path::new(id)?;
    ensure!(
        !id.is_empty() && !id.contains('/') && segment.parts().count() == 1,
        "node id must be a single path segment"
    );
    let node = Path::new(".kixel/node")?.join(&segment)?;
    let path = Path::new(root)?.join(&node)?;
    ensure!(
        !path.as_str().contains(|c: char| c == '*' || c.is_control())
            && !path.parts().any(|part| matches!(part, "." | "..")),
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
    id: u64,
    // Dropping the route retracts the report.
    route: origin::Route,
    demand: track::Demand,
    totals: snapshot::Producer<TotalsFrame>,
    next_ts: Option<Timestamp>,
}

impl Report {
    fn new(id: u64, origin: &origin::Producer, path: &Path) -> Result<Self> {
        let route = origin.route(path.clone(), origin::RouteOptions::hidden())?;
        let info = track::Info::default()
            .with_timescale(Timescale::MILLI)
            .with_compression(track::Compression::Deflate)
            .with_refresh(track::Refresh::default().with_ratio(8))
            .with_max_age(None);
        let track = route
            .broadcast()
            .create_track(TOTALS_TRACK, info)
            .context("node report already has totals")?;
        let totals = snapshot::Producer::new(track, snapshot::Config::default().with_deltas(true));
        let demand = totals.demand();
        route.announce()?;
        Ok(Self {
            id,
            route,
            demand,
            totals,
            next_ts: None,
        })
    }

    /// Finish the track and close the broadcast cleanly so readers see EOF
    /// instead of `Error::Dropped`.
    fn finish(self) {
        if let Err(error) = self.totals.finish() {
            tracing::debug!(%error, "node report track already ended");
        }
        self.route.broadcast().close();
    }
}

#[derive(Default)]
struct ReporterState {
    desired: BTreeSet<Path>,
    reports: BTreeMap<Path, Report>,
    next_id: u64,
    finished: bool,
}

/// The reports of one relay generation.
#[derive(Clone)]
pub(super) struct Reporter {
    origin: origin::Producer,
    registry: Registry,
    state: Arc<Mutex<ReporterState>>,
    notify: Arc<Notify>,
}

impl Reporter {
    pub fn new(origin: origin::Producer, registry: Registry) -> Self {
        Self {
            origin,
            registry,
            state: Default::default(),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Report at exactly `paths`. A path that stays keeps its broadcast, so a
    /// token refresh never interrupts a reader. Mount errors are logged and
    /// retried in the reporter task rather than stopping the node.
    pub fn replace(&self, paths: &BTreeSet<Path>) {
        let removed = {
            let mut state = self.state.lock().expect("reports poisoned");
            if state.finished {
                return;
            }
            state.desired = paths.clone();
            let drop_paths: Vec<Path> = state
                .reports
                .keys()
                .filter(|path| !paths.contains(*path))
                .cloned()
                .collect();
            let mut removed = Vec::with_capacity(drop_paths.len());
            for path in drop_paths {
                if let Some(report) = state.reports.remove(&path) {
                    removed.push(report);
                }
            }
            for path in paths {
                if !state.reports.contains_key(path) {
                    let id = state.next_id;
                    state.next_id = state.next_id.wrapping_add(1);
                    match Report::new(id, &self.origin, path) {
                        Ok(report) => {
                            state.reports.insert(path.clone(), report);
                        }
                        Err(error) => {
                            tracing::warn!(%path, %error, "failed to mount node report, will retry");
                        }
                    }
                }
            }
            removed
        };
        for report in removed {
            report.finish();
        }
        self.notify.notify_one();
    }

    /// Retry mounting any desired paths that failed earlier.
    fn reconcile(&self) -> bool {
        let mut state = self.state.lock().expect("reports poisoned");
        if state.finished {
            return true;
        }
        let missing: Vec<Path> = state
            .desired
            .iter()
            .filter(|path| !state.reports.contains_key(*path))
            .cloned()
            .collect();
        let mut all_ok = true;
        for path in missing {
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            match Report::new(id, &self.origin, &path) {
                Ok(report) => {
                    state.reports.insert(path, report);
                }
                Err(error) => {
                    tracing::warn!(%path, %error, "failed to mount node report, will retry");
                    all_ok = false;
                }
            }
        }
        all_ok
    }

    /// Finish every active report cleanly and prevent further mounts.
    fn finish_all(&self) {
        let reports: Vec<Report> = {
            let mut state = self.state.lock().expect("reports poisoned");
            state.finished = true;
            state.desired.clear();
            std::mem::take(&mut state.reports).into_values().collect()
        };
        for report in reports {
            report.finish();
        }
    }

    /// Drain the registry regularly even while nobody reads, wake immediately
    /// on subscriber demand transitions, retry telemetry errors with backoff,
    /// and perform a final drain + clean `finish()` once accepted sessions leave.
    pub async fn run(self, accepted_left: impl Future<Output = moq_relay::DrainGuard>) {
        let mut ticker = kio::clock::interval(INTERVAL);
        ticker.set_missed_tick_behavior(kio::clock::MissedTickBehavior::Delay);
        let mut drained = Default::default();
        let mut accepted_left = std::pin::pin!(accepted_left);
        let mut demands: BTreeMap<u64, track::Demand> = BTreeMap::new();
        let mut mount_retry: Option<(Duration, tokio::time::Instant)> = None;
        let mut publish_retry: Option<(Duration, tokio::time::Instant)> = None;

        let sync_demands = |demands: &mut BTreeMap<u64, track::Demand>| -> bool {
            let state = self.state.lock().expect("reports poisoned");
            let live_ids: BTreeSet<u64> = state.reports.values().map(|r| r.id).collect();
            demands.retain(|id, _| live_ids.contains(id));
            for report in state.reports.values() {
                demands
                    .entry(report.id)
                    .or_insert_with(|| report.demand.clone());
            }
            state.desired.len() > state.reports.len()
        };

        if sync_demands(&mut demands) {
            let delay = api::backoff(None);
            mount_retry = Some((delay, tokio::time::Instant::now() + delay));
        }

        let guard = loop {
            let has_demands = !demands.is_empty();
            let mount_sleep = async {
                match mount_retry {
                    Some((_, deadline)) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let publish_sleep = async {
                match publish_retry {
                    Some((_, deadline)) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            enum Wake {
                Tick,
                Demand,
                Notify,
                MountRetry,
                PublishRetry,
                Drain(moq_relay::DrainGuard),
            }
            let wake = tokio::select! {
                biased;
                guard = &mut accepted_left => Wake::Drain(guard),
                () = self.notify.notified() => Wake::Notify,
                () = wait_wanted(&mut demands), if has_demands => Wake::Demand,
                () = mount_sleep, if mount_retry.is_some() => Wake::MountRetry,
                () = publish_sleep, if publish_retry.is_some() => Wake::PublishRetry,
                _ = ticker.tick() => Wake::Tick,
            };
            match wake {
                Wake::Drain(guard) => break guard,
                Wake::Notify => {
                    let missing = sync_demands(&mut demands);
                    if missing {
                        if mount_retry.is_none() {
                            let delay = api::backoff(None);
                            mount_retry = Some((delay, tokio::time::Instant::now() + delay));
                        }
                    } else {
                        mount_retry = None;
                    }
                    // A new report may have replaced a failed one.
                    publish_retry = None;
                }
                Wake::MountRetry => {
                    let ok = self.reconcile();
                    let missing = sync_demands(&mut demands);
                    if ok && !missing {
                        mount_retry = None;
                    } else {
                        let delay = api::backoff(mount_retry.map(|(last, _)| last));
                        mount_retry = Some((delay, tokio::time::Instant::now() + delay));
                    }
                }
                Wake::PublishRetry => {
                    let now = kio::clock::now();
                    self.registry.report(&mut drained, now);
                    if let Err(error) = self.publish(now) {
                        tracing::warn!(%error, "node report publish failed, backing off");
                        let missing = sync_demands(&mut demands);
                        if missing && mount_retry.is_none() {
                            let delay = api::backoff(None);
                            mount_retry = Some((delay, tokio::time::Instant::now() + delay));
                        }
                        let delay = api::backoff(publish_retry.map(|(last, _)| last));
                        publish_retry = Some((delay, tokio::time::Instant::now() + delay));
                    } else {
                        publish_retry = None;
                    }
                }
                Wake::Demand => {
                    if publish_retry.is_none() {
                        let now = kio::clock::now();
                        self.registry.report(&mut drained, now);
                        if let Err(error) = self.publish(now) {
                            tracing::warn!(%error, "node report publish failed, backing off");
                            let missing = sync_demands(&mut demands);
                            if missing && mount_retry.is_none() {
                                let delay = api::backoff(None);
                                mount_retry = Some((delay, tokio::time::Instant::now() + delay));
                            }
                            let delay = api::backoff(None);
                            publish_retry = Some((delay, tokio::time::Instant::now() + delay));
                        }
                    }
                }
                Wake::Tick => {
                    let now = kio::clock::now();
                    self.registry.report(&mut drained, now);
                    if publish_retry.is_none()
                        && let Err(error) = self.publish(now)
                    {
                        tracing::warn!(%error, "node report publish failed, backing off");
                        let missing = sync_demands(&mut demands);
                        if missing && mount_retry.is_none() {
                            let delay = api::backoff(None);
                            mount_retry = Some((delay, tokio::time::Instant::now() + delay));
                        }
                        let delay = api::backoff(None);
                        publish_retry = Some((delay, tokio::time::Instant::now() + delay));
                    }
                }
            }
        };

        let now = kio::clock::now();
        self.registry.report(&mut drained, now);
        if let Err(error) = self.publish(now) {
            tracing::warn!(%error, "final node report publish failed");
        }
        self.finish_all();
        drop(guard);
    }

    /// Snapshot and publish to every report that currently has subscriber demand.
    /// Computes totals and JSON/Deflate encoding outside the `state` mutex.
    pub(super) fn publish(&self, now: kio::clock::Instant) -> Result<()> {
        let wanted: Vec<(
            Path,
            u64,
            snapshot::Producer<TotalsFrame>,
            Option<Timestamp>,
        )> = {
            let state = self.state.lock().expect("reports poisoned");
            state
                .reports
                .iter()
                .filter(|(_, report)| report.demand.wanted())
                .map(|(path, report)| {
                    (
                        path.clone(),
                        report.id,
                        report.totals.clone(),
                        report.next_ts,
                    )
                })
                .collect()
        };
        if wanted.is_empty() {
            return Ok(());
        }
        let frame = totals(&self.registry);
        let base_ts = timestamp(now)?;
        let one_ms = Timestamp::from_millis(1)?;
        let mut updates = Vec::with_capacity(wanted.len());
        let mut failed = Vec::new();
        let mut first_error = None;
        for (path, id, mut producer, next_ts) in wanted {
            let ts = next_ts.map_or(
                base_ts,
                |min_ts| {
                    if base_ts < min_ts { min_ts } else { base_ts }
                },
            );
            let mut next = next_ts;
            match producer.update(&frame, ts) {
                Ok(Some(_)) => {
                    next = Some(
                        ts.checked_add(one_ms)
                            .context("report timestamp overflow")?,
                    );
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%path, %error, "failed to write node report frame");
                    if first_error.is_none() {
                        first_error = Some(anyhow::Error::from(error));
                    }
                    failed.push((path, id));
                    continue;
                }
            }
            match producer.poll_refresh(&kio::Waiter::noop()) {
                Poll::Ready(Ok(())) => {
                    // `poll_refresh` opens a new group at `last_written + 1ms`,
                    // so advance `next` past it to keep timestamps monotonic.
                    let refreshed = next.unwrap_or(ts);
                    next = Some(
                        refreshed
                            .checked_add(one_ms)
                            .context("report timestamp overflow")?,
                    );
                }
                Poll::Pending => {}
                Poll::Ready(Err(error)) => {
                    tracing::warn!(%path, %error, "failed to refresh node report track");
                    if first_error.is_none() {
                        first_error = Some(anyhow::Error::from(error));
                    }
                    failed.push((path, id));
                    continue;
                }
            }
            if let Some(next) = next {
                updates.push((path, id, next));
            }
        }
        let broken: Vec<Report> = {
            let mut state = self.state.lock().expect("reports poisoned");
            for (path, id, next) in updates {
                if let Some(report) = state.reports.get_mut(&path)
                    && report.id == id
                {
                    report.next_ts = Some(next);
                }
            }
            let mut broken = Vec::new();
            for (path, id) in failed {
                if state
                    .reports
                    .get(&path)
                    .is_some_and(|report| report.id == id)
                    && let Some(report) = state.reports.remove(&path)
                {
                    broken.push(report);
                }
            }
            broken
        };
        for report in broken {
            report.finish();
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Resolve once any tracked report transitions to wanted (or is initially wanted).
async fn wait_wanted(demands: &mut BTreeMap<u64, track::Demand>) {
    kio::wait(|waiter| {
        let mut closed = Vec::new();
        let mut became_wanted = false;
        for (&id, demand) in demands.iter_mut() {
            match demand.poll_wanted_changed(waiter) {
                Poll::Ready(Ok(true)) => became_wanted = true,
                Poll::Ready(Ok(false)) => {
                    // Re-poll once so `prev == Some(false)` arms `waiter` for
                    // the next `false -> true` transition.
                    match demand.poll_wanted_changed(waiter) {
                        Poll::Ready(Ok(true)) => became_wanted = true,
                        Poll::Ready(Ok(false)) | Poll::Pending => {}
                        Poll::Ready(Err(_)) => closed.push(id),
                    }
                }
                Poll::Ready(Err(_)) => closed.push(id),
                Poll::Pending => {}
            }
        }
        for id in closed {
            demands.remove(&id);
        }
        if became_wanted {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Group keys are wall milliseconds on the process's steady clock, as on every
/// relay stats track, so a wall-clock correction never moves them backwards.
fn timestamp(now: kio::clock::Instant) -> Result<Timestamp> {
    let (start, wall) = kio::clock::origin();
    let since = wall.saturating_duration_since(moq_net::clock::EPOCH)
        + now.saturating_duration_since(start);
    Ok(Timestamp::from_millis(since.as_millis().try_into()?)?)
}

fn totals(registry: &Registry) -> TotalsFrame {
    let snapshot = registry.snapshot();
    let mut frame = TotalsFrame::new();
    for (tier, role, traffic) in snapshot.traffic() {
        let totals = frame.entry(tier.as_str().to_owned()).or_default();
        match role {
            Role::Publisher => totals.publisher = traffic,
            Role::Subscriber => totals.subscriber = traffic,
        }
    }
    for (tier, sessions) in snapshot.sessions() {
        frame.entry(tier.as_str().to_owned()).or_default().sessions = sessions;
    }
    frame
}
