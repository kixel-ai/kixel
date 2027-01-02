//! `N:1` pushes from publishers to the closest listener.

use std::time::Duration;

use anyhow::{Context, Result};
use kixel_net::{
    link::{Attach, CloseCode, Credential, Service},
    stream::Role,
};
use moq_auth::{Claims, Prefix, SigningKey};
use moq_net::link::push;
use moq_net::track::Order;
use moq_net::{frame::Frame, track::Info};

use super::{Fixture, RunningNode, finish_group, start_node, stop_node, tenant_client};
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
        Duration::from_secs(10),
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
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| link.poll_decided(waiter)),
    )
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
    kio::clock::timeout(Duration::from_secs(10), push.listening(&path, false))
        .await
        .expect("listener claim timeout");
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
    wait_for_listener(&node, "ingest").await;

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
        let incoming = kio::clock::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("listener timeout");
        assert_eq!(incoming.offer().path.as_str(), path);
        let mut subscriber = incoming.accept(push::Tune::default());
        let mut group = subscriber
            .recv_group()
            .await
            .expect("receive pushed group")
            .expect("pushed group");
        let frame = group
            .read_frame()
            .await
            .expect("read pushed frame")
            .expect("pushed frame");
        assert_eq!(&frame.payload[..], payload);
        assert!(group.read_frame().await.expect("read group end").is_none());
        assert!(
            subscriber
                .recv_group()
                .await
                .expect("read track end")
                .is_none()
        );
        kio::clock::timeout(Duration::from_secs(10), publish.closed())
            .await
            .expect("push completion timeout")
            .expect("push completion");
        producers.push((link, source, _finished));
    }

    let (backup_link, backup_port, backup_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("backup listener link");
    let backup_claim = push::Claim::new(moq_net::Path::new("ingest").expect("backup path"));
    let backup_identity = backup_claim.identity.clone();
    let backup = backup_switch.listen(backup_claim).expect("backup claim");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| backup_port.poll_synced(waiter)),
    )
    .await
    .expect("backup listener sync timeout");
    drop(listener);
    drop(listener_port);
    listener_link.close(CloseCode::NO_ERROR, "failover");
    kio::clock::timeout(Duration::from_secs(10), listener_link.closed())
        .await
        .expect("listener link close timeout");
    drop(listener_link);

    let (producer_link, _producer_port, producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("failover producer link");
    let (source, _finished) = anycast_source(b"failover");
    let failover_path = moq_net::Path::new("ingest/failover").expect("failover path");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| producer_switch.poll_listening(&failover_path, false, waiter)),
    )
    .await
    .expect("backup failover route sync timeout");
    kio::clock::timeout(
        Duration::from_secs(10),
        kio::wait(|waiter| {
            match producer_switch
                .node()
                .poll_route(None, &failover_path, None, None, waiter)
            {
                std::task::Poll::Ready(toward)
                    if toward.len() == 1 && toward[0].identity == backup_identity =>
                {
                    std::task::Poll::Ready(())
                }
                std::task::Poll::Ready(_) | std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }),
    )
    .await
    .expect("backup listener route selection timeout");
    let offer = push::Offer::new(failover_path, source.name());
    let publish = kio::wait(|waiter| producer_switch.poll_publish(&offer, &source, waiter))
        .await
        .expect("publish failover");
    let incoming = tokio::select! {
        incoming = kio::clock::timeout(Duration::from_secs(10), backup.accept()) => {
            incoming.expect("backup listener timeout")
        }
        result = kio::clock::timeout(Duration::from_secs(10), publish.closed()) => {
            panic!("failover publish ended before backup listener: {result:?}")
        }
    };
    // The failover push is open until it is accepted below, so a route for it
    // would come ahead of this marker.
    let _marker = (node.running.origin)
        .route("marker", Default::default())
        .expect("marker route");
    let first = kio::clock::timeout(Duration::from_secs(10), routes.next())
        .await
        .expect("marker route timeout")
        .expect("marker route announcement");
    assert_eq!(
        first.announce.prefix.as_str(),
        "marker",
        "push tracks are absent from broadcast route announcements"
    );
    let mut subscriber = incoming.accept(push::Tune::default());
    let mut group = subscriber
        .recv_group()
        .await
        .expect("receive failover group")
        .expect("failover group");
    assert_eq!(
        &group
            .read_frame()
            .await
            .expect("read failover frame")
            .expect("failover frame")
            .payload[..],
        b"failover"
    );
    assert!(
        group
            .read_frame()
            .await
            .expect("read failover end")
            .is_none()
    );
    assert!(
        subscriber
            .recv_group()
            .await
            .expect("read failover track end")
            .is_none()
    );
    kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("failover completion timeout")
        .expect("failover completion");

    drop(producers);
    drop(producer_link);
    drop(backup_link);
    stop_node(node.running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_buffer_bounds_pending_groups() {
    let node = start_anycast_node_with_limits(128, moq_relay::Size::from(4 << 10)).await;
    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("buffered").expect("listener path"),
        ))
        .expect("listener claim");
    wait_for_listener(&node, "buffered").await;
    let (_producer_link, producer_port, _producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("producer link");
    let mut sources = Vec::new();
    let mut subscribers = Vec::new();
    for index in 0..64u8 {
        let source = moq_net::broadcast::Info::new()
            .produce()
            .create_track(
                "video",
                Info::default()
                    .with_timescale(moq_net::Timescale::MILLI)
                    .with_max_age(None),
            )
            .expect("buffered source");
        let offer = push::Offer::new(
            moq_net::Path::new(&format!("buffered/track-{index}")).expect("offer path"),
            source.name(),
        );
        let publish = producer_port
            .publish(offer, &source)
            .expect("publish buffered track");
        let incoming = kio::clock::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("buffered listener timeout");
        let subscriber = incoming.accept(
            push::Tune::default()
                .with_max_delay(None)
                .with_order(Order::Ascending),
        );
        kio::clock::timeout(Duration::from_secs(10), publish.accepted())
            .await
            .expect("buffered acceptance timeout")
            .expect("buffered push refusal");
        sources.push(source);
        subscribers.push((subscriber, publish));
    }
    for (index, source) in sources.iter().enumerate() {
        let group = source
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(index as u64).expect("timestamp"),
                vec![index as u8; 16 << 10],
            ))
            .expect("buffered group");
        finish_group(group);
    }
    let mut finished = Vec::new();
    for source in sources {
        finished.push(source.finish().expect("finish buffered source"));
    }
    let mut seen = Vec::new();
    for (index, (mut subscriber, publish)) in subscribers.into_iter().enumerate() {
        if let Some(mut group) = subscriber
            .recv_group()
            .await
            .expect("receive buffered group")
        {
            // Pressure can shed the only frame after the group was announced.
            // MoQ reports that loss as Evicted instead of skipping the group.
            match group.read_frame().await {
                Err(moq_net::Error::Stream(moq_net::StreamError::Evicted)) => {}
                Ok(Some(frame)) => {
                    assert_eq!(&frame.payload[..], &[index as u8; 16 << 10]);
                    assert!(
                        group
                            .read_frame()
                            .await
                            .expect("buffered frame end")
                            .is_none()
                    );
                    seen.push(index);
                }
                other => panic!("expected one buffered frame or eviction, got {other:?}"),
            }
            assert!(
                subscriber
                    .recv_group()
                    .await
                    .expect("buffered track end")
                    .is_none()
            );
        }
        kio::clock::timeout(Duration::from_secs(10), publish.closed())
            .await
            .expect("buffered completion timeout")
            .expect("buffered completion");
    }
    assert!(!seen.is_empty(), "push buffer dropped every group");
    assert!(
        seen.len() < 64,
        "push buffer retained every group: {seen:?}"
    );
    stop_node(node.running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_and_listen_grants_are_directional() {
    let node = start_anycast_node().await;

    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, false, true))
            .await
            .expect("listener link");
    let _listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused").expect("listener path"),
        ))
        .expect("listener claim");
    wait_for_listener(&node, "refused").await;
    let (_publisher_link, publisher_port, _publisher_switch) =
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
    let result = kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("unauthorized push timeout");
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNAUTHORIZED))
        ),
        "a listen-only grant published unexpectedly: {result:?}"
    );

    let (_denied_listener_link, _denied_listener_port, denied_listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.fixture.signing, true, false))
            .await
            .expect("push-only listener link");
    let _denied_listener = denied_listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused-listen").expect("denied listener path"),
        ))
        .expect("denied listener claim");
    let (_all_publisher_link, all_publisher_port, _all_publisher_switch) =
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
    let result = kio::clock::timeout(Duration::from_secs(10), publish.closed())
        .await
        .expect("denied listen timeout");
    assert!(
        matches!(
            result,
            Err(push::Error::Refused(push::RefuseCode::UNROUTABLE))
        ),
        "a push-only grant listened unexpectedly: {result:?}"
    );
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
