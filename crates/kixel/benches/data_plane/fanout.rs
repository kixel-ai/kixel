use std::cell::Cell;

use futures_util::{StreamExt, stream::FuturesUnordered};
use moq_net::{
    Client, Server, Timestamp, Version, cache, frame::Frame, origin, stats, track,
    transport::memory,
};
use swole::{Counter, bench};
use tokio::runtime::Runtime;

use super::{delivered, runtime};

static UPSTREAM: Counter = Counter::new("upstream").in_bytes();
static SUBSCRIBERS: Counter = Counter::new("subscribers");
static FRAME: [u8; 16 * 1024] = [0x5a; 16 * 1024];

struct Fanout {
    publisher: track::Producer,
    readers: Vec<track::Subscriber>,
    stats: stats::Registry,
    sequence: u64,
    received: Vec<Frame>,
    _route: origin::Route,
    _sessions: (moq_net::Session, moq_net::Session),
    _upstream: origin::Producer,
    _edge: moq_relay::cluster::Cluster,
    rt: Runtime,
}

fn setup(n: usize) -> Fanout {
    let rt = runtime(1);
    let (publisher, readers, stats, route, sessions, upstream, edge) = rt.block_on(async {
        // Each round consumes the live edge. Reclaim prior groups as it advances.
        let mut config = origin::Config::default();
        config.pool = cache::Pool::new(cache::Config::default().with_capacity(0));
        let upstream = moq_tokio::origin::spawn_config(config);
        let edge = super::cluster();
        let version: Version = "moq-lite-07".parse().unwrap();
        let mut config = memory::Config::default();
        config.protocol = Some(version.alpn().to_string());
        let (client, server) = memory::pair(config);
        let stats = stats::Registry::new(Default::default());
        let ingress = stats
            .tier(Default::default())
            .session(stats::SessionInfo::new(
                moq_net::Path::new("upstream").unwrap(),
            ));
        let push = Client::new()
            .with_versions(version.into())
            .with_publisher(upstream.consume());
        let receive = Server::new()
            .with_versions(version.into())
            .with_subscriber(edge.origin.clone())
            .with_stats(ingress);
        let sessions = tokio::join!(
            async {
                let (session, driver) = push.connect(kio::clock::now(), client).await.unwrap();
                tokio::spawn(moq_net::clock::run(driver));
                session
            },
            async {
                let (session, driver) = receive.accept(kio::clock::now(), server).await.unwrap();
                tokio::spawn(moq_net::clock::run(driver));
                session
            }
        );
        let route = upstream.route("bench", Default::default()).unwrap();
        let publisher = route
            .broadcast()
            .create_track(
                "video",
                track::Info::default()
                    .with_max_age(None)
                    .with_timescale(moq_net::Timescale::MILLI),
            )
            .unwrap();
        let remote = edge
            .origin
            .consume()
            .follow("bench", None)
            .unwrap()
            .available()
            .await
            .unwrap()
            .unwrap();
        let mut readers = Vec::new();
        for _ in 0..n {
            readers.push(
                remote
                    .track("video")
                    .unwrap()
                    .subscribe(None)
                    .await
                    .unwrap(),
            );
        }
        (publisher, readers, stats, route, sessions, upstream, edge)
    });
    Fanout {
        publisher,
        readers,
        stats,
        sequence: 0,
        received: Vec::with_capacity(n),
        _route: route,
        _sessions: sessions,
        _upstream: upstream,
        _edge: edge,
        rt,
    }
}

// Count the edge's actual session traffic independently of what the
// publisher wrote. Keep the registry snapshot out of the cost per reader.
fn verify(fan: &mut Fanout) {
    assert_eq!(fan.received.len(), fan.readers.len());
    for frame in fan.received.drain(..) {
        assert_eq!(frame.payload[..], FRAME);
    }
    let traffic = fan
        .stats
        .snapshot()
        .traffic()
        .into_iter()
        .find(|(_, role, _)| *role == stats::Role::Subscriber)
        .unwrap()
        .2;
    assert_eq!(traffic.subscriptions_started, 1);
    assert_eq!(traffic.frames, fan.sequence);
    assert_eq!(traffic.bytes, fan.sequence * FRAME.len() as u64);
}

#[bench(args = [1,8,64], setup = setup, after = verify, bytes = |n| n * FRAME.len())]
fn local(fan: &mut Fanout) {
    fan.sequence += 1;
    let timestamp = Timestamp::from_millis(fan.sequence).unwrap();
    let mut sum = 0;
    fan.rt.block_on(async {
        // Give each reader its own waker and register all of them before
        // publishing. Sequential awaits mostly measure cache hits.
        let waiting = Cell::new(0);
        let mut pending = FuturesUnordered::new();
        for subscriber in &mut fan.readers {
            let waiting = &waiting;
            pending.push(async move {
                waiting.set(waiting.get() + 1);
                let mut group = subscriber.recv_group().await.unwrap().unwrap();
                let frame = group.read_frame().await.unwrap().unwrap();
                assert_eq!(frame.timestamp, timestamp);
                assert!(group.read_frame().await.unwrap().is_none());
                frame
            });
        }
        assert!(futures_util::poll!(pending.next()).is_pending());
        assert_eq!(waiting.get(), pending.len());

        let group = fan
            .publisher
            .append_group(Frame::new(timestamp, &FRAME[..]))
            .unwrap();
        let end = group.start + 1;
        group.finish_at(end).unwrap();
        while let Some(frame) = pending.next().await {
            sum += u64::from(frame.payload[0]);
            fan.received.push(frame);
        }
    });
    UPSTREAM.add(FRAME.len() as u64);
    SUBSCRIBERS.add(fan.readers.len() as u64);
    delivered(FRAME.len() * fan.readers.len(), sum, 0);
}
