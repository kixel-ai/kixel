//! What an uplink, a peer and a local client can learn from a node's report.
use std::collections::BTreeSet;

use moq_net::{
    Timescale, Timestamp,
    frame::Frame,
    origin::{Route, RouteKind, Routes},
    stats::{Role, Traffic},
    track,
};
use moq_stats::{TotalsFrame, consume::TotalsConsumer};

use super::*;
use crate::control::report::{self, INTERVAL, Reporter};

const A: &str = ".kixel/node/a";
const B: &str = ".kixel/node/b";

/// Everything one origin discovers, hidden names included.
struct Watch {
    routes: Routes,
    live: BTreeSet<String>,
    seen: BTreeSet<String>,
}

impl Watch {
    fn new(origin: &moq_net::origin::Producer) -> Self {
        Self {
            routes: origin.consume().with_hidden(true).routes(),
            live: Default::default(),
            seen: Default::default(),
        }
    }

    async fn until(&mut self, paths: &[&str]) {
        let found = timeout(WAIT, async {
            while !paths.iter().all(|path| self.live.contains(*path)) {
                let event = self.routes.next().await.expect("origin closed");
                let path = event.announce.prefix.to_string();
                if event.kind == RouteKind::End {
                    self.live.remove(&path);
                } else {
                    self.seen.insert(path.clone());
                    self.live.insert(path);
                }
            }
        })
        .await;
        assert!(found.is_ok(), "missing {paths:?}, found {:?}", self.live);
    }

    #[track_caller]
    fn saw_only(&self, paths: &[&str]) {
        assert_eq!(self.seen, paths.iter().map(|p| p.to_string()).collect());
    }
}

fn jwt(signing: &moq_auth::SigningKey, id: &str, root: &str, publish: &str) -> String {
    let claims = moq_auth::Claims::default()
        .with_root(root)
        .with_id(id.parse::<moq_auth::TokenId>().unwrap())
        .with_publish([publish.parse().unwrap()])
        .with_subscribe(["".parse().unwrap()])
        .with_expires(kio::clock::Wall::now() + Duration::from_mins(15));
    signing.sign(&claims).unwrap().to_string()
}

fn url(node: &Node, root: &str) -> String {
    public_url(node.live.public, root)
}

/// An uplink that omits import and export scopes and opens every other one.
fn uplink(node: &Node, root: &str, token: &str) -> Value {
    json!({"url": url(node, root), "root": root, "token": token,
        "dial": [""], "accept": [""], "push": [""], "listen": [""]})
}

fn publish(node: &Node, path: &str) -> (Route, track::Producer) {
    let route = (node.live.cluster.origin)
        .route(path, Default::default())
        .unwrap();
    let info = track::Info::default()
        .with_timescale(Timescale::MILLI)
        .with_max_age(None);
    let track = route.broadcast().create_track("video", info).unwrap();
    track
        .append_group(Frame::new(Timestamp::from_millis(1).unwrap(), "frame"))
        .unwrap()
        .finish_at(1)
        .unwrap();
    (route, track)
}

/// A local client that has received payload, and what keeps it watching.
async fn view(
    panel: &Panel,
    node: &Node,
    token: &str,
    path: &str,
) -> (moq_tokio::Connection, track::Subscriber) {
    let origin = moq_tokio::origin::spawn();
    let mut config = moq_tokio::connect::Config::default();
    config.tls.root = vec![panel.path("ca.pem")];
    let client = config
        .init(Default::default())
        .unwrap()
        .with_reconnect(false)
        .with_credentials(vec![token.parse().unwrap()])
        .with_subscriber(origin.clone());
    let url: url::Url = url(node, "").parse().unwrap();
    timeout(WAIT, async {
        let session = client.connect(url).await.unwrap();
        Watch::new(&origin).until(&[path]).await;
        let broadcast = origin.consume().request(path, None).await.unwrap();
        let mut video = (broadcast.track("video").unwrap())
            .subscribe(None)
            .await
            .unwrap();
        video.recv_group().await.unwrap().expect("no payload");
        (session, video)
    })
    .await
    .expect("viewer got no payload")
}

async fn read(node: &Node, path: &str) -> TotalsConsumer {
    let broadcast = (node.live.cluster.origin.consume())
        .request(path, None)
        .await
        .unwrap();
    for other in ["prefix.json", "secret/prefix.json", "video"] {
        let track = broadcast.track(other).unwrap();
        assert!(track.subscribe(None).await.is_err(), "{other} was served");
    }
    moq_stats::Consumer::new(broadcast).totals().unwrap()
}

/// The first report that satisfies `done`. Every one holds tier totals alone.
async fn report(totals: &mut TotalsConsumer, done: impl Fn(&TotalsFrame) -> bool) -> TotalsFrame {
    let mut last = None;
    let found = timeout(WAIT, async {
        loop {
            let frame = totals.next().await.unwrap().expect("report ended");
            assert!(
                (frame.keys()).all(|tier| tier.is_empty() || tier == CLUSTER_TIER),
                "{frame:?}"
            );
            if done(&frame) {
                return frame;
            }
            last = Some(frame);
        }
    })
    .await;
    found.unwrap_or_else(|_| panic!("unexpected report {last:?}"))
}

/// What a node received from its sessions.
fn ingress(node: &Node) -> Traffic {
    let mut total = Traffic::default();
    for (_, role, traffic) in node.live.cluster.stats.snapshot().traffic() {
        if role == Role::Subscriber {
            total.add(traffic);
        }
    }
    total
}

#[tokio::test]
async fn reports_count_only_local_clients_and_leak_no_local_name() {
    tokio::task::LocalSet::new().run_until(peered()).await;
}

async fn peered() {
    let mesh = Mesh::new();
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
    let (mut a_panel, mut b_panel) = (
        public(&mesh, "a", &signing).await,
        public(&mesh, "b", &signing).await,
    );
    a_panel.slow_drain();
    b_panel.slow_drain();
    let (mut a, mut b) = (a_panel.start(&[]).await, b_panel.start(&[]).await);
    let (a_cert, b_cert) = (a_panel.certificate().await, b_panel.certificate().await);
    let open = |panel: &Panel, cert| {
        let mut peer = panel.peer(cert);
        for scope in ["dial", "accept", "push", "listen"] {
            peer[scope] = json!([""]);
        }
        json!([peer])
    };
    a_panel.snapshot["peers"] = open(&b_panel, &b_cert);
    b_panel.snapshot["peers"] = open(&a_panel, &a_cert);
    // Cache-only nodes, each holding the one grant the panel adds.
    a_panel.snapshot["upstreams"] = json!([uplink(&cdn, "", &jwt(&signing, "a", "", A))]);
    b_panel.snapshot["upstreams"] = json!([uplink(&cdn, "", &jwt(&signing, "b", "", B))]);
    let _camera = publish(&a, "secret");
    // Peers forward each other's routes, so both uplinks could offer this.
    let _ghost = publish(&a, ".kixel/node/ghost");
    a_panel.apply(&mut a).await;
    b_panel.apply(&mut b).await;
    a.links(2).await;
    b.links(2).await;

    let mut upstream = Watch::new(&cdn.live.cluster.origin);
    let mut peer = Watch::new(&b.live.cluster.origin);
    upstream.until(&[A, B]).await;
    peer.until(&["secret", A, B, ".kixel/node/ghost"]).await;

    // The second viewer pulls the camera over the peer link.
    let client = jwt(&signing, "viewer", "", "unused");
    let viewers = [
        view(&a_panel, &a, &client, "secret").await,
        view(&b_panel, &b, &client, "secret").await,
    ];

    tokio::time::sleep(3 * INTERVAL).await;
    let idle = ingress(&cdn);
    assert_eq!((idle.subscriptions_started, idle.bytes), (0, 0));

    let mut readers = [read(&cdn, A).await, read(&cdn, B).await];
    for reader in &mut readers {
        let frame = report(reader, |frame| {
            frame[""].sessions.subscribers == Some(1)
                && frame[CLUSTER_TIER].sessions.subscribers >= Some(1)
        })
        .await;
        // No link counts as a client, whether this node dialed or accepted it.
        assert_eq!(frame[""].sessions.sessions_started, 1, "{frame:?}");
        assert!(frame[""].publisher.bytes > 0, "{frame:?}");
    }
    assert!(ingress(&cdn).bytes > 0);

    // The last reader leaving stops the traffic. The upstream itself keeps the
    // idle subscription open a while longer.
    for reader in &mut readers {
        report(reader, |_| true).await;
    }
    drop(readers);
    tokio::time::sleep(INTERVAL).await;
    let stopped = ingress(&cdn).bytes;
    tokio::time::sleep(3 * INTERVAL).await;
    assert_eq!(ingress(&cdn).bytes, stopped);

    // Nor does the node itself keep a name it could report.
    let mut kept = moq_net::stats::Report::default();
    (a.live.cluster.stats).report(&mut kept, kio::clock::now());
    assert!(!kept.traffic.is_empty());
    assert!(kept.traffic.iter().all(|row| row.path.is_empty()));
    assert!(kept.sessions.iter().all(|row| row.label.is_empty()));

    // A wildcard token exposes non-hidden routes while still excluding hidden
    // `.kixel/...` paths; explicit dot-prefixed grants still publish them.
    // Even that uplink has nothing under `.stats` to find.
    upstream.saw_only(&[A, B]);
    a_panel.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "wide", "", ""));
    a_panel.apply(&mut a).await;
    let _marker = publish(&a, "after-wide");
    upstream.until(&["secret", "after-wide"]).await;
    upstream.saw_only(&["secret", A, B, "after-wide"]);
    a_panel.snapshot["upstreams"][0]["token"] =
        json!(jwt(&signing, "explicit-ghost", "", ".kixel/node/ghost"));
    a_panel.apply(&mut a).await;
    upstream.until(&[".kixel/node/ghost"]).await;
    upstream.saw_only(&["secret", A, B, "after-wide", ".kixel/node/ghost"]);
    a_panel.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "a-restore", "", A));
    a_panel.apply(&mut a).await;
    upstream.until(&[A]).await;
    let _last = publish(&b, "last");
    peer.until(&["last"]).await;
    peer.saw_only(&["secret", A, B, ".kixel/node/ghost", "after-wide", "last"]);
    for node in [&cdn, &a, &b] {
        for path in [".stats", ".stats/node", ".stats/node/a", ".stats/node/b"] {
            let found = (node.live.cluster.origin.consume())
                .request(path, None)
                .await;
            assert!(found.is_err(), "{path} was routable");
        }
    }
    // Peers that dial each other hold a drain open, so unlink them first.
    drop(viewers);
    for (panel, node) in [(&mut a_panel, &mut a), (&mut b_panel, &mut b)] {
        panel.snapshot["peers"] = json!([]);
        panel.apply(node).await;
    }
    a.links(1).await;
    b.links(1).await;
    // A watched node stops as promptly as any other.
    for (node, path) in [(a, A), (b, B)] {
        let mut reader = read(&cdn, path).await;
        report(&mut reader, |_| true).await;
        node.stop().await;
    }
    cdn.stop().await;
}

#[tokio::test]
async fn reports_survive_token_refresh_and_relay_rebuild() {
    tokio::task::LocalSet::new().run_until(rebuilt()).await;
}

async fn rebuilt() {
    const REPORT: &str = "project/.kixel/node/edge";
    const FOREIGN: [&str; 2] = ["project/.kixel/node/other", "project/private"];
    let grant = ".kixel/node/edge";
    let mesh = Mesh::new();
    let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
    let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
    let mut edge = public(&mesh, "edge", &signing).await;
    edge.snapshot["upstreams"] = json!([uplink(
        &cdn,
        "project",
        &jwt(&signing, "first", "project", grant)
    )]);
    let mut node = edge.start(&[]).await;
    let _foreign = FOREIGN.map(|path| publish(&node, path));
    let mut upstream = Watch::new(&cdn.live.cluster.origin);
    upstream.until(&[REPORT]).await;
    let mut totals = read(&cdn, REPORT).await;
    report(&mut totals, |_| true).await;

    // The same subscription carries on over the same session.
    let link = node.links(1).await;
    edge.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "second", "project", grant));
    edge.apply(&mut node).await;
    let client = jwt(&signing, "viewer", "", "unused");
    let viewer = view(&edge, &node, &client, FOREIGN[1]).await;
    report(&mut totals, |f| f[""].sessions.subscribers == Some(1)).await;
    drop(viewer);
    report(&mut totals, |f| f[""].sessions.subscribers == Some(0)).await;
    assert_eq!(node.links(1).await, link);

    for enabled in [false, true] {
        edge.snapshot["kixel"] = json!(enabled);
        edge.snapshot["upstreams"][0]["token"] =
            json!(jwt(&signing, &format!("kixel-{enabled}"), "project", grant));
        edge.apply(&mut node).await;
        // The old report ends with its relay. The next counts from zero.
        timeout(WAIT, async {
            while let Ok(Some(_)) = totals.next().await {}
        })
        .await
        .expect("the retired relay still reports");
        totals = timeout(WAIT, async {
            loop {
                let origin = cdn.live.cluster.origin.consume();
                if origin.request(REPORT, None).await.is_ok() {
                    return read(&cdn, REPORT).await;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the rebuilt relay does not report");
        let _foreign = FOREIGN.map(|path| publish(&node, path));
        let frame = report(&mut totals, |_| true).await;
        let clients = frame.get("").cloned().unwrap_or_default();
        assert_eq!(clients.sessions.sessions_started, 0, "{frame:?}");
        // Drained twice more, after the foreign names were offered.
        for _ in 0..2 {
            report(&mut totals, |_| true).await;
        }
    }
    upstream.saw_only(&[REPORT]);
    let _foreign = FOREIGN.map(|path| publish(&node, path));
    let _marker = publish(&node, "project/after-wide");
    edge.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "wide", "project", ""));
    edge.apply(&mut node).await;
    upstream
        .until(&["project/private", "project/after-wide"])
        .await;
    upstream.saw_only(&[REPORT, "project/private", "project/after-wide"]);
    edge.snapshot["upstreams"][0]["token"] = json!(jwt(
        &signing,
        "explicit-other",
        "project",
        ".kixel/node/other"
    ));
    edge.apply(&mut node).await;
    upstream.until(&["project/.kixel/node/other"]).await;

    // Without an uplink there is nobody to report to.
    let mut local = Watch::new(&node.live.cluster.origin);
    local.until(&[REPORT]).await;
    edge.snapshot["upstreams"] = json!([]);
    edge.apply(&mut node).await;
    timeout(WAIT, async {
        while (node.live.cluster.origin.consume())
            .request(REPORT, None)
            .await
            .is_ok()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the report outlived its uplink");
    node.stop().await;
    cdn.stop().await;
}

#[tokio::test]
async fn reports_encode_nothing_until_read() {
    let origin = moq_tokio::origin::spawn();
    let reporter = Reporter::new(origin.clone(), report::registry());
    reporter.replace(&[report::path("", "a").unwrap()].into());
    let publish = || reporter.publish(kio::clock::now()).unwrap();
    publish();
    let broadcast = origin.consume().request(A, None).await.unwrap();
    let mut totals = moq_stats::Consumer::new(broadcast).totals().unwrap();
    // A reader gets nothing that was encoded before it arrived.
    let early = timeout(INTERVAL, totals.next()).await;
    assert!(early.is_err(), "{early:?}");
    publish();
    assert!(
        timeout(WAIT, totals.next())
            .await
            .unwrap()
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn static_nodes_collect_and_publish_no_stats() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let panel = Panel::new(Mesh::new(), "edge").await;
            panel.start(&[]).await.stop().await;
            let config = crate::test::resolve(panel.static_cli("leaf.pem"));
            let (builder, cluster_trigger) = crate::build_relay(config.relay);
            let relay = builder.load().await.unwrap();
            assert!(!relay.cluster().stats.is_enabled());
            let origin = relay.cluster().origin.clone();
            let trigger = relay.shutdown_trigger().clone();
            let task = tokio::spawn(crate::run_node(
                relay,
                cluster_trigger,
                config.policy,
                Default::default(),
            ));
            let mut watch = Watch::new(&origin);
            tokio::time::sleep(2 * INTERVAL).await;
            let _last = origin.route("last", Default::default()).unwrap();
            watch.until(&["last"]).await;
            watch.saw_only(&["last"]);
            trigger.start();
            task.await.unwrap().unwrap();
        })
        .await;
}

#[test]
fn control_owns_collection_and_refuses_unpublishable_reports() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("node.toml");
    for setting in ["[stats]\nmode='aggregate'", "[cluster]\ntier='mine'"] {
        fs::write(&file, setting).unwrap();
        let cli = crate::Cli {
            control: Some("https://example.com/v1/projects/p/sites/s/nodes/n".into()),
            config: Some(file.clone()),
            ..Default::default()
        };
        let err = cli.resolve().err().unwrap().to_string();
        assert!(err.contains("cluster.tier"), "{err}");
    }
    let path = report::path;
    assert_eq!(path("", "a").unwrap().as_str(), A);
    assert_eq!(path("p/q", "a").unwrap().as_str(), "p/q/.kixel/node/a");
    for (root, id) in [
        ("p/*", "a"),
        ("p/..", "a"),
        ("p", "*"),
        ("p", "a\n"),
        ("", ""),
        ("p", ""),
        ("p", "a/b"),
        ("p", "/a"),
        ("p", "a/"),
        ("p", "."),
        ("p", ".."),
    ] {
        assert!(path(root, id).is_err(), "{root:?} {id:?}");
    }
}

#[tokio::test]
async fn revoking_every_ca_withdraws_uplinks_until_trust_returns() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::new();
            let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
            let mut edge = public(&mesh, "edge", &signing).await;
            edge.snapshot["upstreams"] = json!([uplink(
                &cdn,
                "project",
                &jwt(&signing, "edge", "project", ".kixel/node/edge")
            )]);
            let mut node = edge.start(&[]).await;
            edge.attempted().await;
            node.links(1).await;
            edge.snapshot["revoked_certs"] = json!([fingerprint(&mesh.root)]);
            edge.apply(&mut node).await;
            // No reply could verify, so the node asks for no certificate.
            tokio::time::sleep(api::backoff(None)).await;
            assert!(edge.attempts.try_recv().is_err());
            assert!(fs::read(edge.path("ca.pem")).unwrap().is_empty());
            assert!(node.live.roots.borrow().is_empty());
            assert!(node.live.cluster.peers().snapshot().peers.is_empty());
            assert!(
                node.live
                    .cluster
                    .origin
                    .consume()
                    .request("project/.kixel/node/edge", None)
                    .await
                    .is_err()
            );
            edge.snapshot["revoked_certs"] = json!([]);
            edge.apply(&mut node).await;
            node.links(1).await;
            node.stop().await;
            cdn.stop().await;
        })
        .await;
}

#[tokio::test]
async fn starting_with_every_ca_revoked_serves_clients_until_trust_returns() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mesh = Mesh::new();
            let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let (cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
            let mut edge = public(&mesh, "edge", &signing).await;
            edge.snapshot["upstreams"] = json!([uplink(
                &cdn,
                "project",
                &jwt(&signing, "edge", "project", ".kixel/node/edge")
            )]);
            edge.snapshot["revoked_certs"] = json!([fingerprint(&mesh.root)]);
            let mut node = edge.start(&[]).await;
            edge.attempted().await;
            assert!(fs::read(edge.path("ca.pem")).unwrap().is_empty());
            let _cam = publish(&node, "project/cam");
            let client = jwt(&signing, "viewer", "", "unused");
            // The upstream's panel still holds the CA behind the public certificate.
            let viewer = view(&cdn_panel, &node, &client, "project/cam").await;
            assert!(node.live.cluster.peers().snapshot().peers.is_empty());
            drop(probe(edge.addr).expect("mesh listener is still bound"));
            drop(viewer);
            edge.snapshot["revoked_certs"] = json!([]);
            edge.apply(&mut node).await;
            node.links(1).await;
            node.stop().await;
            cdn.stop().await;
        })
        .await;
}

#[tokio::test]
async fn revoking_every_ca_while_rejoining_starts_without_the_mesh() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let old = Mesh::direct();
            let new = Mesh::direct();
            let mut panel = Panel::new(old.clone(), "edge").await;
            panel.snapshot["mesh_ca"] = json!(new.root);
            panel.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            panel.events.send_replace(panel.snapshot.clone());
            let (mut task, mut rx) = panel.launch(&[]);
            // The old signer still answers, so the node keeps asking.
            for _ in 0..2 {
                panel.attempted().await;
            }
            panel.snapshot["revoked_certs"] =
                json!([fingerprint(&old.root), fingerprint(&new.root)]);
            panel.events.send_replace(panel.snapshot.clone());
            let live = observe(&mut task, &mut rx).await;
            let mut node = Node { task, rx, live };
            assert!(fs::read(panel.path("ca.pem")).unwrap().is_empty());
            // Nothing is issued while no CA is trusted, so the next one is new.
            while panel.issued.try_recv().is_ok() {}
            panel.authority.send_replace(new.clone());
            panel.snapshot["revoked_certs"] = json!([fingerprint(&old.root)]);
            panel.apply(&mut node).await;
            let fresh = panel.certificate().await;
            panel.installed(&fresh).await;
            assert_eq!(fs::read_to_string(panel.path("ca.pem")).unwrap(), new.root);
            node.stop().await;
        })
        .await;
}

#[tokio::test]
async fn report_mount_errors_are_non_fatal_and_recover_with_backoff() {
    tokio::task::LocalSet::new()
        .run_until(async {
            const REPORT: &str = "project/.kixel/node/edge";
            let mesh = Mesh::new();
            let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
            let mut edge = public(&mesh, "edge", &signing).await;
            let mut node = edge.start(&[]).await;
            let mut mounts = node.live.reporter.fail_first_mount();
            let mut upstream = Watch::new(&cdn.live.cluster.origin);
            let _cam = publish(&node, "project/cam");
            edge.snapshot["upstreams"] = json!([uplink(
                &cdn,
                "project",
                &jwt(&signing, "edge", "project", ".kixel/node/edge")
            )]);
            edge.apply(&mut node).await;
            node.links(1).await;
            let client = jwt(&signing, "viewer", "", "unused");
            let viewer = view(&edge, &node, &client, "project/cam").await;
            let failed = timeout(WAIT, mounts.recv()).await.unwrap().unwrap();
            let retried = timeout(WAIT, mounts.recv()).await.unwrap().unwrap();
            assert!(retried - failed >= api::backoff(None));
            upstream.until(&[REPORT]).await;
            let mut totals = read(&cdn, REPORT).await;
            report(&mut totals, |f| f[""].sessions.subscribers == Some(1)).await;
            drop(viewer);
            node.stop().await;
            cdn.stop().await;
        })
        .await;
}

#[tokio::test]
async fn report_delivers_immediately_on_cold_start_uses_deltas_and_finishes_cleanly() {
    tokio::task::LocalSet::new()
        .run_until(async {
            const REPORT: &str = "project/.kixel/node/edge";
            let mesh = Mesh::new();
            let signing = moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
            let mut edge = public(&mesh, "edge", &signing).await;
            edge.slow_drain();
            edge.snapshot["upstreams"] = json!([uplink(
                &cdn,
                "project",
                &jwt(&signing, "edge", "project", ".kixel/node/edge")
            )]);
            let node = edge.start(&[]).await;
            let _cam = publish(&node, "project/cam");
            let mut upstream = Watch::new(&cdn.live.cluster.origin);
            upstream.until(&[REPORT]).await;

            // Inspect track::Info directly: max_age(None), Deflate, Refresh(ratio=8).
            let local_bc = node
                .live
                .cluster
                .origin
                .consume()
                .request(REPORT, None)
                .await
                .unwrap();
            let mut raw = local_bc
                .track(moq_stats::TOTALS_TRACK)
                .unwrap()
                .subscribe(None)
                .await
                .unwrap();
            let info = raw.info();
            assert_eq!(info.max_age, None);
            assert_eq!(info.compression, track::Compression::Deflate);
            assert_eq!(info.refresh, track::Refresh::default().with_ratio(8));

            // Demand transition wakes Reporter::run immediately (well under INTERVAL).
            let started = Instant::now();
            let mut group = timeout(Duration::from_millis(500), raw.recv_group())
                .await
                .expect("cold-start report waited for full 1s interval")
                .unwrap()
                .expect("first group missing");
            assert!(started.elapsed() < INTERVAL);
            assert!(
                timeout(Duration::from_millis(500), group.read_frame())
                    .await
                    .unwrap()
                    .unwrap()
                    .is_some()
            );

            // Subsequent changes stay in the same group as deltas (no 1 group/s churn).
            let client = jwt(&signing, "viewer", "", "unused");
            let viewer = view(&edge, &node, &client, "project/cam").await;
            let delta = timeout(WAIT, group.read_frame())
                .await
                .expect("delta frame missing from open group")
                .unwrap();
            assert!(delta.is_some(), "expected delta frame in open group");
            drop(group);
            drop(raw);

            // Verify Refresh::with_ratio(8) + poll_refresh() rolls a fresh group
            // once deltas outweigh 8x the initial snapshot and a late joiner arrives.
            {
                let origin = moq_tokio::origin::spawn();
                let reg = report::registry();
                let rep = Reporter::new(origin.clone(), reg.clone());
                let p = report::path("", "refresh").unwrap();
                rep.replace(&[p.clone()].into());
                let bc = origin.consume().request(p.as_str(), None).await.unwrap();
                let mut first_sub = bc
                    .track(moq_stats::TOTALS_TRACK)
                    .unwrap()
                    .subscribe(None)
                    .await
                    .unwrap();
                // Open group 0 with an empty snapshot (`{}`), then append a populated
                // delta whose compressed size easily exceeds 8x frame 0 so a late joiner
                // triggers Refresh(ratio=8) and poll_refresh() rolls a fresh group.
                let mut now = kio::clock::now();
                let mut drained = Default::default();
                reg.report(&mut drained, now);
                rep.publish(now).unwrap();
                let first_group = timeout(WAIT, first_sub.recv_group())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let start_group = first_group.start;
                for _ in 0..5 {
                    now = now.checked_add(Duration::from_millis(10)).unwrap();
                    let s = reg
                        .tier(moq_net::stats::Tier::default())
                        .session(moq_net::stats::SessionInfo::new(moq_net::Path::empty()));
                    drop(s);
                    reg.report(&mut drained, now);
                    rep.publish(now).unwrap();
                }
                // Verify all delta updates stayed in the single open group.
                assert!(
                    timeout(Duration::from_millis(50), first_sub.recv_group())
                        .await
                        .is_err(),
                    "unexpected group roll before late joiner"
                );
                // Late joiner triggers Refresh(ratio=8); once the origin forwarder
                // propagates the refresh ask, publish() calls poll_refresh() and
                // opens a newer group strictly past `start_group`.
                let mut joiner = bc
                    .track(moq_stats::TOTALS_TRACK)
                    .unwrap()
                    .subscribe(None)
                    .await
                    .unwrap();
                let refreshed = timeout(WAIT, async {
                    loop {
                        now = now.checked_add(Duration::from_millis(10)).unwrap();
                        reg.report(&mut drained, now);
                        rep.publish(now).unwrap();
                        if let Ok(Ok(Some(g))) =
                            timeout(Duration::from_millis(20), joiner.recv_group()).await
                            && g.start > start_group
                        {
                            return g.start;
                        }
                    }
                })
                .await
                .expect("poll_refresh did not open a fresh group past ratio=8");
                assert!(refreshed > start_group);
            }

            // Remote subscriber over uplink receives final totals and clean EOF on drain.
            let mut remote = read(&cdn, REPORT).await;
            report(&mut remote, |f| f[""].sessions.subscribers == Some(1)).await;
            node.live.trigger.start();
            // Accepted viewer leaving allows accepted_left() to resolve and finish reports.
            drop(viewer);
            let mut ended_cleanly = false;
            let mut saw_ended = false;
            timeout(WAIT, async {
                loop {
                    match remote.next().await {
                        Ok(Some(frame)) => {
                            if frame
                                .get("")
                                .is_some_and(|t| t.sessions.sessions_ended >= 1)
                            {
                                saw_ended = true;
                            }
                        }
                        Ok(None) => {
                            ended_cleanly = true;
                            break;
                        }
                        Err(err) => panic!("report aborted instead of finishing cleanly: {err:?}"),
                    }
                }
            })
            .await
            .expect("remote report did not finish cleanly on drain");
            assert!(ended_cleanly, "report did not end with clean EOF");
            assert!(saw_ended, "final drain did not report ended session");
            timeout(WAIT, node.task).await.unwrap().unwrap().unwrap();
            cdn.stop().await;
        })
        .await;
}

#[tokio::test]
async fn explicit_kixel_subscribe_grants_are_refused_on_real_nodes() {
    tokio::task::LocalSet::new()
        .run_until(async {
            const REPORT: &str = "project/.kixel/node/edge";
            let mesh = Mesh::new();
            let signing =
                moq_auth::SigningKey::generate(moq_auth::Algorithm::EdDSA, None).unwrap();
            let (_cdn_panel, cdn) = upstream(&mesh, "cdn", &signing).await;
            let mut edge = public(&mesh, "edge", &signing).await;
            edge.snapshot["upstreams"] = json!([uplink(
                &cdn,
                "project",
                &jwt(&signing, "edge", "project", ".kixel/node/edge")
            )]);
            let node = edge.start(&[]).await;
            let _cam = publish(&node, "project/cam");
            Watch::new(&cdn.live.cluster.origin).until(&[REPORT]).await;

            let connect = |token: String, path: &str| {
                let mut config = moq_tokio::connect::Config::default();
                config.tls.root = vec![edge.path("ca.pem")];
                let url: url::Url = url(&node, path).parse().unwrap();
                async move {
                    let origin = moq_tokio::origin::spawn();
                    let client = config
                        .init(Default::default())
                        .unwrap()
                        .with_reconnect(false)
                        .with_credentials(vec![token.parse().unwrap()])
                        .with_subscriber(origin.clone());
                    let session = timeout(WAIT, client.connect(url)).await.unwrap()?;
                    Ok::<_, moq_tokio::Error>((session, origin))
                }
            };

            // 1. Explicit `.kixel` and `project/.kixel/node/edge` subscribe tokens are refused.
            for (root, path, sub) in [
                ("project", "project", ".kixel"),
                ("project", "project", ".kixel/node/edge"),
                ("", "", REPORT),
                ("project/.kixel", "project/.kixel", ""),
                ("project", REPORT, ""),
            ] {
                let claims = moq_auth::Claims::default()
                    .with_root(root)
                    .with_subscribe([sub.parse().unwrap()])
                    .with_expires(kio::clock::Wall::now() + Duration::from_mins(15));
                let tok = signing.sign(&claims).unwrap().to_string();
                assert!(
                    connect(tok, path).await.is_err(),
                    "explicit .kixel subscribe should be refused: root={root:?} path={path:?} sub={sub:?}"
                );
            }

            // 2. Mixed token keeps `cam` subscribe while stripping `.kixel/node/edge`.
            let claims = moq_auth::Claims::default()
                .with_root("project")
                .with_subscribe(["cam".parse().unwrap(), ".kixel/node/edge".parse().unwrap()])
                .with_expires(kio::clock::Wall::now() + Duration::from_mins(15));
            let tok = signing.sign(&claims).unwrap().to_string();
            let (session, origin) = connect(tok, "project").await.unwrap();
            Watch::new(&origin).until(&["cam"]).await;
            let denied = timeout(
                Duration::from_millis(500),
                origin.consume().request(".kixel/node/edge", None),
            )
            .await;
            assert!(
                !matches!(denied, Ok(Ok(_))),
                "mixed token must not reach .kixel/node/edge"
            );
            session.close().await.unwrap();

            // 3. mTLS peer with a `.kixel` root cannot subscribe to node reports on a real node:
            // subscribe-only connection is refused at admission, and a bidirectional peer
            // connects for publish only while subscribing to `node/edge` is denied.
            let mut peer_panel = Panel::new(mesh.clone(), "peer").await;
            let edge_cert = edge.certificate().await;
            let mut inbound = edge.peer(&edge_cert);
            let unused = UdpSocket::bind((edge.addr.ip(), 0)).unwrap();
            inbound["url"] = json!(format!("https://{}", unused.local_addr().unwrap()));
            peer_panel.snapshot["peers"] = json!([inbound]);
            let peer_node = peer_panel.start(&[]).await;
            let peer_cert = peer_panel.certificate().await;
            let mut kixel_peer = peer_panel.peer(&peer_cert);
            kixel_peer["root"] = json!("project/.kixel");
            edge.snapshot["peers"] = json!([kixel_peer]);
            let mut node = node;
            edge.apply(&mut node).await;
            // The edge also dials the peer. Its local mount cannot export
            // the report in that direction either.
            node.links(2).await;
            assert!(peer_node.live.cluster.origin.consume().request("node/edge", None).await.is_err());
            let mut peer_cfg = moq_tokio::connect::Config::default();
            peer_cfg.tls.root = vec![peer_panel.path("ca.pem")];
            peer_cfg.tls.cert = Some(peer_panel.path("leaf.pem"));
            peer_cfg.tls.key = Some(peer_panel.path("key.pem"));
            let peer_url: url::Url = format!("https://{}/", edge.addr).parse().unwrap();
            let sub_only_origin = moq_tokio::origin::spawn();
            let sub_only_client = peer_cfg
                .clone()
                .init(Default::default())
                .unwrap()
                .with_reconnect(false)
                .with_subscriber(sub_only_origin);
            assert!(
                timeout(WAIT, sub_only_client.connect(peer_url.clone()))
                    .await
                    .unwrap()
                    .is_err(),
                "subscribe-only mTLS peer with .kixel root must be refused"
            );
            let peer_origin = moq_tokio::origin::spawn();
            let peer_pub = moq_tokio::origin::spawn();
            let peer_client = peer_cfg
                .init(Default::default())
                .unwrap()
                .with_reconnect(false)
                .with_publisher(peer_pub)
                .with_subscriber(peer_origin.clone());
            let peer_conn = timeout(WAIT, peer_client.connect(peer_url))
                .await
                .unwrap()
                .unwrap();
            let denied = timeout(
                Duration::from_millis(500),
                peer_origin.consume().request("node/edge", None),
            )
            .await;
            assert!(
                !matches!(denied, Ok(Ok(_))),
                "mTLS peer with .kixel root must not subscribe to node/edge"
            );
            peer_conn.close().await.unwrap();
            edge.snapshot["peers"] = json!([]);
            edge.apply(&mut node).await;
            node.links(1).await;
            peer_node.stop().await;

            node.stop().await;
            cdn.stop().await;
        })
        .await;
}
