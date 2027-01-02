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
    format!("https://localhost:{}/{root}", node.live.public.port())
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

    // Only the tokens hid the local names: an unrestricted one offers them.
    // Even that uplink has nothing under `.stats` to find.
    upstream.saw_only(&[A, B]);
    a_panel.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "wide", "", ""));
    a_panel.apply(&mut a).await;
    upstream.until(&["secret", ".kixel/node/ghost"]).await;
    upstream.saw_only(&["secret", A, B, ".kixel/node/ghost"]);
    let _last = publish(&b, "last");
    peer.until(&["last"]).await;
    peer.saw_only(&["secret", A, B, ".kixel/node/ghost", "last"]);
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
    edge.snapshot["upstreams"][0]["token"] = json!(jwt(&signing, "wide", "project", ""));
    edge.apply(&mut node).await;
    upstream.until(&FOREIGN).await;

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
    reporter
        .replace(&[report::path("", "a").unwrap()].into())
        .unwrap();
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
            let panel = Panel::new(Mesh::new(), "edge", false).await;
            panel.start(&[]).await.stop().await;
            let config = crate::test::resolve(panel.static_cli("leaf.pem"));
            let relay = moq_relay::Relay::load(config.relay).await.unwrap();
            assert!(!relay.cluster().stats.is_enabled());
            let origin = relay.cluster().origin.clone();
            let trigger = relay.shutdown_trigger().clone();
            let task = tokio::spawn(crate::run_node(relay, config.policy, Default::default()));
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
    for (root, id) in [("p/*", "a"), ("p/..", "a"), ("p", "*"), ("p", "a\n")] {
        assert!(path(root, id).is_err(), "{root:?} {id:?}");
    }
}
