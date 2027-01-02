//! `N:1` pushes from publishers to the closest listener.

use anyhow::{Context, Result};
use kixel_net::{
    link::{Attach, CloseCode, Credential, Service},
    stream::Role,
};
use moq_auth::{Claims, Prefix, SigningKey};
use moq_net::link::push;
use moq_net::track::Order;
use moq_net::{frame::Frame, track::Info};

use super::{
    Fixture, RunningNode, TEST_TIMEOUT, finish_group, start_node, stop_node, tenant_client, within,
};
use crate::test::resolve;

struct AnycastNode {
    fixture: Fixture,
    running: RunningNode,
}

async fn start_anycast_node() -> AnycastNode {
    start_anycast_node_with_limits(64, moq_relay::Size::from(4 << 10)).await
}

async fn start_anycast_node_with_limits(
    push_groups: usize,
    push_buffer: moq_relay::Size,
) -> AnycastNode {
    let fixture = Fixture::new();
    let mut cli = fixture.cli("local");
    cli.kixel = Some(true);
    let mut config = resolve(cli);
    config.relay.kixel.client.pushes = 128;
    config.relay.kixel.client.push_groups = push_groups;
    config.relay.kixel.client.push_buffer = push_buffer;
    let running = start_node(config).await;
    AnycastNode { fixture, running }
}

fn anycast_jwt(signing: &SigningKey, push: bool, listen: bool) -> String {
    anycast_jwt_with_id(signing, push, listen, None)
}

fn anycast_jwt_with_id(
    signing: &SigningKey,
    push: bool,
    listen: bool,
    jti: Option<&str>,
) -> String {
    let mut claims = Claims::default().with_root("tenant-a");
    if let Some(id) = jti {
        claims = claims.with_id(id.parse::<moq_auth::TokenId>().expect("valid token id"));
    }
    if push {
        claims = claims.with_push([Prefix::all()]);
    }
    if listen {
        claims = claims.with_listen([Prefix::all()]);
    }
    signing.sign(&claims).expect("sign anycast JWT").to_string()
}

async fn anycast_link(
    node: &AnycastNode,
    jwt: &str,
) -> Result<(moq_tokio::link::Link, push::Port, push::Switch)> {
    let client = tenant_client(&node.fixture.mesh.root, jwt);
    let url: url::Url = format!("https://localhost:{}/tenant-a", node.running.public.port())
        .parse()
        .expect("anycast URL");
    let dialed = kio::clock::timeout(
        TEST_TIMEOUT,
        client.link(url, moq_tokio::link::Config::default()),
    )
    .await
    .context("anycast link timeout")??;
    let (switch, timers) = push::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let config = kixel_net::link::Config::new()
        .with_credential(Credential::new(jwt.to_owned())?)
        .with_grant(kixel_net::auth::Grant::all())
        .with_service(Service::MoqPush, Attach::new(switch.node().clone()));
    let link = dialed.start(config)?;
    kio::clock::timeout(TEST_TIMEOUT, kio::wait(|waiter| link.poll_decided(waiter)))
        .await
        .context("anycast auth timeout")??;
    let (port, driver) = switch.attach(&link, Role::Client, push::Limits::default())?;
    tokio::spawn(driver.run());
    Ok((link, port, switch))
}

/// Wait until the node knows of a listener at `path`. It refuses a push that
/// arrives before the listener's claim does.
async fn wait_for_listener(node: &AnycastNode, path: &str) {
    let path = moq_net::Path::new(&format!("tenant-a/{path}")).expect("listener path");
    let push = node.running.push.as_ref().expect("kixel enabled");
    assert!(within("listener claim", push.listening(&path, false)).await);
}

/// Wait until the node knows no listener remains at `path`.
async fn wait_for_listener_gone(node: &AnycastNode, path: &str) {
    let path = moq_net::Path::new(&format!("tenant-a/{path}")).expect("listener path");
    let push = node.running.push.as_ref().expect("kixel enabled");
    assert!(!within("listener withdrawal", push.listening(&path, true)).await);
}

fn anycast_source(payload: &'static [u8]) -> (moq_net::track::Producer, moq_net::track::Finished) {
    let source = moq_net::broadcast::Info::new()
        .produce()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("anycast source");
    let group = source
        .append_group(Frame::new(moq_net::Timestamp::ZERO, payload))
        .expect("anycast group");
    finish_group(group);
    let finished = source.clone().finish().expect("finish anycast source");
    (source, finished)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_pushes_reach_one_listener_without_broadcast_announcements() {
    let node = start_anycast_node().await;
    let mut routes = node.running.origin.consume().routes();
    let (listener_link, listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest").expect("listener path"),
        ))
        .expect("listener claim");
    let listener_marker = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest-primary").expect("listener marker path"),
        ))
        .expect("listener marker claim");
    wait_for_listener(&node, "ingest").await;
    wait_for_listener(&node, "ingest-primary").await;

    let mut producers = Vec::new();
    for index in 0..3 {
        let (link, port, _switch) =
            anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
                .await
                .expect("producer link");
        let payload = match index {
            0 => b"producer-0".as_slice(),
            1 => b"producer-1".as_slice(),
            _ => b"producer-2".as_slice(),
        };
        let (source, _finished) = anycast_source(payload);
        let path = format!("ingest/{index}");
        let offer = push::Offer::new(
            moq_net::Path::new(&path).expect("offer path"),
            source.name(),
        );
        let publish = port.publish(offer, &source).expect("publish push");
        let incoming = within("listener accept", listener.accept()).await;
        assert_eq!(incoming.offer().path.as_str(), path);
        let mut subscriber = incoming.accept(push::Tune::default());
        let mut group = within("receive pushed group", subscriber.recv_group())
            .await
            .expect("receive pushed group")
            .expect("pushed group");
        let frame = within("read pushed frame", group.read_frame())
            .await
            .expect("read pushed frame")
            .expect("pushed frame");
        assert_eq!(&frame.payload[..], payload);
        assert!(
            within("read pushed group end", group.read_frame())
                .await
                .expect("read group end")
                .is_none()
        );
        assert!(
            within("read pushed track end", subscriber.recv_group())
                .await
                .expect("read track end")
                .is_none()
        );
        within("push completion", publish.closed())
            .await
            .expect("push completion");
        producers.push((link, source, _finished));
    }

    let (backup_link, _backup_port, backup_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("backup listener link");
    let backup_claim = push::Claim::new(moq_net::Path::new("ingest").expect("backup path"));
    let backup_identity = backup_claim.identity.clone();
    let backup = backup_switch.listen(backup_claim).expect("backup claim");
    let _backup_marker = backup_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest-backup").expect("backup marker path"),
        ))
        .expect("backup marker claim");
    wait_for_listener(&node, "ingest-backup").await;

    // The marker belongs only to the primary. Its withdrawal orders the
    // removal of the primary claim before the new producer takes its snapshot.
    drop(listener);
    drop(listener_marker);
    drop(listener_port);
    listener_link.close(CloseCode::NO_ERROR, "failover");
    within("listener link close", listener_link.closed()).await;
    drop(listener_link);
    wait_for_listener_gone(&node, "ingest-primary").await;

    let (producer_link, producer_port, producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("failover producer link");
    let (source, _finished) = anycast_source(b"failover");
    let failover_path = moq_net::Path::new("ingest/failover").expect("failover path");
    within(
        "failover producer sync",
        kio::wait(|waiter| producer_port.poll_synced(waiter)),
    )
    .await;
    within(
        "backup failover route sync",
        kio::wait(|waiter| producer_switch.poll_listening(&failover_path, false, waiter)),
    )
    .await;
    let toward = within(
        "backup listener route selection",
        kio::wait(|waiter| {
            producer_switch
                .node()
                .poll_route(None, &failover_path, None, None, waiter)
        }),
    )
    .await;
    assert_eq!(
        toward.len(),
        1,
        "expected only backup listener route after primary withdrawal: {toward:?}"
    );
    assert_eq!(toward[0].identity, backup_identity);
    let offer = push::Offer::new(failover_path, source.name());
    let publish = within(
        "publish failover",
        kio::wait(|waiter| producer_switch.poll_publish(&offer, &source, waiter)),
    )
    .await
    .expect("publish failover");
    let incoming = tokio::select! {
        incoming = within("backup listener accept", backup.accept()) => incoming,
        result = within("failover publish closed", publish.closed()) => {
            panic!("failover publish ended before backup listener: {result:?}")
        }
    };
    // The failover push is open until it is accepted below, so a route for it
    // would come ahead of this marker.
    let _marker = (node.running.origin)
        .route("marker", Default::default())
        .expect("marker route");
    let first = within("marker route", routes.next())
        .await
        .expect("marker route announcement");
    assert_eq!(
        first.announce.prefix.as_str(),
        "marker",
        "push tracks are absent from broadcast route announcements"
    );
    let mut subscriber = incoming.accept(push::Tune::default());
    let mut group = within("receive failover group", subscriber.recv_group())
        .await
        .expect("receive failover group")
        .expect("failover group");
    assert_eq!(
        &within("read failover frame", group.read_frame())
            .await
            .expect("read failover frame")
            .expect("failover frame")
            .payload[..],
        b"failover"
    );
    assert!(
        within("read failover end", group.read_frame())
            .await
            .expect("read failover end")
            .is_none()
    );
    assert!(
        within("read failover track end", subscriber.recv_group())
            .await
            .expect("read failover track end")
            .is_none()
    );
    within("failover completion", publish.closed())
        .await
        .expect("failover completion");

    drop(producers);
    drop(producer_link);
    drop(backup_link);
    stop_node(node.running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_buffer_bounds_pending_groups() {
    // 20 KiB fits one 12 KiB group (with group/frame overhead) and overflows
    // once a second 12 KiB group arrives on the same client link.
    let node = start_anycast_node_with_limits(128, moq_relay::Size::from(20 << 10)).await;
    // Listen on the relay's own switch so frames stay billed to the client
    // link's push_buffer until we explicitly read them, avoiding egress races.
    let listener = node
        .running
        .push
        .as_ref()
        .expect("kixel enabled")
        .listen(push::Claim::new(
            moq_net::Path::new("tenant-a/buffered").expect("listener path"),
        ))
        .expect("listener claim");
    let (producer_link, producer_port, _producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("producer link");

    let open_track = |name: &str, priority: i8| {
        let source = moq_net::broadcast::Info::new()
            .produce()
            .create_track(
                "video",
                Info::default()
                    .with_timescale(moq_net::Timescale::MILLI)
                    .with_max_age(None)
                    .with_priority(priority),
            )
            .expect("buffered source");
        let offer = push::Offer::new(
            moq_net::Path::new(&format!("buffered/{name}")).expect("offer path"),
            source.name(),
        );
        let publish = producer_port
            .publish(offer, &source)
            .expect("publish buffered track");
        (source, publish)
    };

    let (low_source, low_publish) = open_track("low", 0);
    let low_incoming = within("low listener accept", listener.accept()).await;
    let mut low_sub = low_incoming.accept(
        push::Tune::default()
            .with_max_delay(None)
            .with_order(Order::Ascending)
            .with_priority(0),
    );
    within("low publish accepted", low_publish.accepted())
        .await
        .expect("low push refused");

    let (high_source, high_publish) = open_track("high", 10);
    let high_incoming = within("high listener accept", listener.accept()).await;
    let mut high_sub = high_incoming.accept(
        push::Tune::default()
            .with_max_delay(None)
            .with_order(Order::Ascending)
            .with_priority(10),
    );
    within("high publish accepted", high_publish.accepted())
        .await
        .expect("high push refused");

    // Ingest and hold a complete 12 KiB group on the lower-priority track
    // without reading its frame yet, so it remains live in push_buffer.
    let low_group = low_source
        .append_group(Frame::new(
            moq_net::Timestamp::from_millis(1).expect("timestamp"),
            vec![0x11; 12 << 10],
        ))
        .expect("low buffered group");
    finish_group(low_group);
    let mut low_recv = within("low recv_group", low_sub.recv_group())
        .await
        .expect("receive low buffered group")
        .expect("low buffered group");
    within("low group finished", low_recv.finished())
        .await
        .expect("low group finished");

    // A second 12 KiB group on the higher-priority track pushes the link over
    // its 20 KiB push_buffer and must evict the older lower-priority edge.
    let high_payload = vec![0x22; 12 << 10];
    let high_group = high_source
        .append_group(Frame::new(
            moq_net::Timestamp::from_millis(2).expect("timestamp"),
            high_payload.clone(),
        ))
        .expect("high buffered group");
    finish_group(high_group);
    let mut high_recv = within("high recv_group", high_sub.recv_group())
        .await
        .expect("receive high buffered group")
        .expect("high buffered group");
    // A frame is readable before the writer settles the link's eviction
    // debt. Keep both frames unread through GROUP_END so neither can pay
    // that debt as an already-consumed frame.
    within("high group finished", high_recv.finished())
        .await
        .expect("high group finished");
    let evicted = within("low read_frame", low_recv.read_frame()).await;
    assert!(
        matches!(
            evicted,
            Err(moq_net::Error::Stream(moq_net::StreamError::Evicted))
        ),
        "expected low-priority eviction, got {:?}",
        evicted.map(|frame| frame.map(|f| f.payload.len()))
    );

    let frame = within("high read_frame", high_recv.read_frame())
        .await
        .expect("read high buffered frame")
        .expect("high buffered frame");
    assert_eq!(&frame.payload[..], &high_payload[..]);
    assert!(
        within("high frame end", high_recv.read_frame())
            .await
            .expect("high buffered frame end")
            .is_none()
    );

    let _low_finished = low_source.finish().expect("finish low source");
    let _high_finished = high_source.finish().expect("finish high source");
    assert!(
        within("low track end", low_sub.recv_group())
            .await
            .expect("low track end")
            .is_none()
    );
    assert!(
        within("high track end", high_sub.recv_group())
            .await
            .expect("high track end")
            .is_none()
    );
    within("low publish completion", low_publish.closed())
        .await
        .expect("low publish completion");
    within("high publish completion", high_publish.closed())
        .await
        .expect("high publish completion");
    producer_link.close(CloseCode::NO_ERROR, "done");
    stop_node(node.running).await;
}

/// A live client filters unauthorized claims before sending. Cross a grant
/// change in flight so the receiving link must enforce the same restriction.
async fn check_in_flight_claim(scoped: kixel_net::auth::Grant) {
    use kixel_net::{auth::Grant, link, transport::memory};

    let now = kio::clock::now();
    let (client, _client_timers) = push::Switch::new(None, now);
    let (relay, _relay_timers) = push::Switch::new(None, now);
    let config = |switch: &push::Switch| {
        link::Config::new()
            .with_grant(Grant::all())
            .with_service(Service::MoqPush, Attach::new(switch.node().clone()))
    };
    let (tx, rx) = memory::pair(Default::default());
    let (peer, mut sender) = link::connect(tx, config(&client), now).unwrap();
    let waiter = &kio::Waiter::noop();
    sender.poll(now, waiter).unwrap();
    let request = within("push setup", link::Accept::new(rx).request())
        .await
        .unwrap();
    let (server, mut receiver) = request.ok(config(&relay), now).unwrap();
    let (port, mut driver) = relay
        .attach(&server, Role::Client, push::Limits::default())
        .unwrap();
    within(
        "initial push claims",
        kio::wait(|w| {
            receiver.poll(now, w).unwrap();
            sender.poll(now, w).unwrap();
            std::task::ready!(peer.poll_granted_changed(w, None)).unwrap();
            port.poll_synced(w)
        }),
    )
    .await;

    let denied = moq_net::Path::new("refused-listen").unwrap();
    let marker = moq_net::Path::new("z-marker").unwrap();
    let _listener = client.listen(push::Claim::new(denied.clone())).unwrap();
    sender.poll(now, waiter).unwrap();
    let _marker = client.listen(push::Claim::new(marker.clone())).unwrap();
    sender.poll(now, waiter).unwrap();

    // Read both claims under the live node's narrower grant. Don't drive
    // the sender again, so it cannot withdraw or resend either claim.
    server.grant(scoped);
    receiver.poll(now, waiter).unwrap();
    assert!(driver.poll(waiter).is_pending());
    assert_eq!(
        relay.poll_listening(&marker, false, waiter),
        std::task::Poll::Ready(true)
    );
    assert_eq!(
        relay.poll_listening(&denied, true, waiter),
        std::task::Poll::Ready(false),
        "relay installed an out-of-scope listener"
    );

    // Restoring the grant must expose the held claim without another send.
    server.grant(Grant::all());
    receiver.poll(now, waiter).unwrap();
    assert!(driver.poll(waiter).is_pending());
    assert_eq!(
        relay.poll_listening(&denied, false, waiter),
        std::task::Poll::Ready(true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_and_listen_grants_are_directional() {
    let node = start_anycast_node().await;

    let (listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused").expect("listener path"),
        ))
        .expect("listener claim");
    wait_for_listener(&node, "refused").await;
    let (publisher_link, publisher_port, _publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("publisher link");
    let (source, _finished) = anycast_source(b"unauthorized-push");
    let offer = push::Offer::new(
        moq_net::Path::new("refused/push").expect("offer path"),
        source.name(),
    );
    let publish = publisher_port
        .publish(offer, &source)
        .expect("unauthorized publish setup");
    let result = tokio::select! {
        incoming = listener.accept() => panic!("unauthorized publisher reached {:?}", incoming.offer().path),
        result = within("unauthorized push", publish.closed()) => result,
    };
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNAUTHORIZED))
        ),
        "a listen-only grant published unexpectedly: {result:?}"
    );

    // Push-only JWT must receive an empty listen grant from the relay.
    let (push_only_link, _push_only_port, _push_only_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("push-only listener link");
    let granted = within(
        "push-only grant",
        kio::wait(|waiter| push_only_link.poll_granted_changed(waiter, None)),
    )
    .await
    .expect("push-only relay grant");
    assert!(
        !granted.push.is_empty(),
        "push-only grant should allow push"
    );
    assert!(
        granted.listen.is_empty(),
        "push-only grant unexpectedly allowed listen: {:?}",
        granted.listen
    );

    // Give a link full push rights and listen rights only for `z-marker`.
    // The client filters claims by grant. Observe a later authorized claim
    // on the same route stream before probing for a leaked listener.
    let scoped = Claims::default()
        .with_root("tenant-a")
        .with_push([Prefix::all()])
        .with_listen(["z-marker".parse::<Prefix>().unwrap()]);
    let jwt = node.fixture.signing.sign(&scoped).expect("scoped JWT");
    let (denied_link, _denied_port, denied_listener_switch) = anycast_link(&node, &jwt.to_string())
        .await
        .expect("scoped-listen link");
    let denied_listener = denied_listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused-listen").expect("denied listener path"),
        ))
        .expect("denied listener claim");
    let _marker_listener = denied_listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("z-marker").expect("marker listener path"),
        ))
        .expect("marker listener claim");
    wait_for_listener(&node, "z-marker").await;
    let path = moq_net::Path::new("tenant-a/refused-listen/push").unwrap();
    let push = node.running.push.as_ref().expect("kixel enabled");
    assert_eq!(
        futures_util::FutureExt::now_or_never(push.listening(&path, true)),
        Some(false),
        "node installed an out-of-scope listener"
    );
    check_in_flight_claim(denied_link.granted()).await;

    let (all_publisher_link, all_publisher_port, _all_publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, true))
            .await
            .expect("all-rights publisher link");
    let (source, _finished) = anycast_source(b"unauthorized-listen");
    let offer = push::Offer::new(
        moq_net::Path::new("refused-listen/push").expect("denied offer path"),
        source.name(),
    );
    let publish = all_publisher_port
        .publish(offer, &source)
        .expect("denied listen publish setup");
    let result = tokio::select! {
        incoming = denied_listener.accept() => {
            panic!("unauthorized listener received pushed track: {:?}", incoming.offer().path);
        }
        result = within("denied listen", publish.closed()) => result,
    };
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNROUTABLE))
        ),
        "a marker-only grant listened outside its scope: {result:?}"
    );
    // Close the clients before the relay starts its graceful drain.
    for link in [
        listener_link,
        publisher_link,
        push_only_link,
        denied_link,
        all_publisher_link,
    ] {
        link.close(CloseCode::NO_ERROR, "done");
    }
    stop_node(node.running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_carries_jti_metadata_and_replaces_epoch_across_reconnect() {
    let node = start_anycast_node().await;

    let (listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest").expect("listener path"),
        ))
        .expect("listener claim");
    wait_for_listener(&node, "ingest").await;

    // First connection with jti opens an active push track at epoch 1.
    let jti_jwt = anycast_jwt_with_id(&node.fixture.signing, true, false, Some("caller-1"));
    let (link1, port1, _switch1) = anycast_link(&node, &jti_jwt).await.expect("pusher 1 link");
    let identity = moq_net::Identity::random();
    let source1 = moq_net::broadcast::Info::new()
        .produce()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .expect("epoch 1 source");
    finish_group(
        source1
            .append_group(Frame::new(moq_net::Timestamp::ZERO, b"epoch-1".as_slice()))
            .expect("epoch 1 group"),
    );
    let offer1 = push::Offer::new(
        moq_net::Path::new("ingest/cam").expect("offer 1 path"),
        source1.name(),
    )
    .with_identity(identity.clone())
    .with_epoch(1);
    let publish1 = port1.publish(offer1, &source1).expect("publish epoch 1");
    let incoming1 = kio::clock::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("epoch 1 listener timeout");
    let offer1_seen = incoming1.offer().clone();
    assert_eq!(offer1_seen.epoch, 1);
    assert_eq!(offer1_seen.metadata.get("jti"), Some("caller-1"));
    let mut sub1 = incoming1.accept(push::Tune::default());
    let mut group1 = sub1
        .recv_group()
        .await
        .expect("epoch 1 group")
        .expect("epoch 1 group some");
    let frame1 = group1
        .read_frame()
        .await
        .expect("epoch 1 frame")
        .expect("epoch 1 frame some");
    assert_eq!(&frame1.payload[..], b"epoch-1");

    // Reconnect with the same jti and offer epoch 2 for the same identity:
    // the relay carries identical non-empty metadata across reconnect so the
    // listener authenticates Offer::epoch replacement (per push.rs:106-109).
    let (link2, port2, _switch2) = anycast_link(&node, &jti_jwt).await.expect("pusher 2 link");
    let (source2, _finished2) = anycast_source(b"epoch-2");
    let offer2 = push::Offer::new(
        moq_net::Path::new("ingest/cam").expect("offer 2 path"),
        source2.name(),
    )
    .with_identity(identity.clone())
    .with_epoch(2);
    let publish2 = port2.publish(offer2, &source2).expect("publish epoch 2");
    let incoming2 = kio::clock::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("epoch 2 listener timeout");
    let offer2_seen = incoming2.offer().clone();
    assert_eq!(offer2_seen.identity, offer1_seen.identity);
    assert_eq!(offer2_seen.epoch, 2);
    assert!(!offer2_seen.metadata.is_empty());
    assert_eq!(offer2_seen.metadata, offer1_seen.metadata);
    assert_eq!(offer2_seen.metadata.get("jti"), Some("caller-1"));
    // Listener authorizes epoch replacement because non-empty metadata matches and epoch increased.
    drop(group1);
    drop(sub1);
    let replaced = kio::clock::timeout(Duration::from_secs(10), publish1.closed())
        .await
        .expect("epoch 1 replacement timeout");
    assert!(
        matches!(replaced, Err(push::Error::Reset(_))),
        "epoch 1 should reset after listener replacement, got {replaced:?}"
    );
    let mut sub2 = incoming2.accept(push::Tune::default());
    let mut group2 = sub2
        .recv_group()
        .await
        .expect("epoch 2 group")
        .expect("epoch 2 group some");
    let frame2 = group2
        .read_frame()
        .await
        .expect("epoch 2 frame")
        .expect("epoch 2 frame some");
    assert_eq!(&frame2.payload[..], b"epoch-2");
    assert!(
        group2
            .read_frame()
            .await
            .expect("epoch 2 group end")
            .is_none()
    );
    assert!(
        sub2.recv_group()
            .await
            .expect("epoch 2 track end")
            .is_none()
    );
    kio::clock::timeout(Duration::from_secs(10), publish2.closed())
        .await
        .expect("epoch 2 completion timeout")
        .expect("epoch 2 completion");
    drop(source1);
    drop(link1);
    drop(link2);

    // A JWT without jti carries empty metadata (cannot authenticate epoch replacement).
    let anon_jwt = anycast_jwt_with_id(&node.fixture.signing, true, false, None);
    let (link3, port3, _switch3) = anycast_link(&node, &anon_jwt).await.expect("anon link");
    let (source3, _finished3) = anycast_source(b"no-jti");
    let offer3 = push::Offer::new(
        moq_net::Path::new("ingest/anon").expect("offer 3 path"),
        source3.name(),
    )
    .with_identity(identity)
    .with_epoch(3);
    let publish3 = port3.publish(offer3, &source3).expect("publish no-jti");
    let incoming3 = kio::clock::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("no-jti listener timeout");
    assert!(
        incoming3.offer().metadata.is_empty(),
        "expected empty metadata without jti, got {:?}",
        incoming3.offer().metadata
    );
    assert_ne!(incoming3.offer().metadata, offer2_seen.metadata);
    let mut sub3 = incoming3.accept(push::Tune::default());
    let mut group3 = sub3
        .recv_group()
        .await
        .expect("no-jti group")
        .expect("no-jti group some");
    let frame3 = group3
        .read_frame()
        .await
        .expect("no-jti frame")
        .expect("no-jti frame some");
    assert_eq!(&frame3.payload[..], b"no-jti");
    assert!(
        group3
            .read_frame()
            .await
            .expect("no-jti group end")
            .is_none()
    );
    assert!(sub3.recv_group().await.expect("no-jti track end").is_none());
    kio::clock::timeout(Duration::from_secs(10), publish3.closed())
        .await
        .expect("no-jti completion timeout")
        .expect("no-jti completion");
    drop(link3);
    drop(listener_link);
    stop_node(node.running).await;
}
