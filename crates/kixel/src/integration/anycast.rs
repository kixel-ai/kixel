//! `N:1` pushes from publishers to the closest listener.

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result};
use kixel_net::{
    link::{Attach, CloseCode, Credential, Service},
    stream::Role,
};
use moq_auth::{Algorithm, Claims, Prefix, SigningKey};
use moq_net::link::push;
use moq_net::track::Order;
use moq_net::{frame::Frame, track::Info};

use super::{mesh_files, node_cli, start_node, tenant_client};

struct AnycastNode {
    _dir: tempfile::TempDir,
    root: PathBuf,
    signing: SigningKey,
    origin: moq_net::origin::Producer,
    public: std::net::SocketAddr,
    trigger: moq_relay::shutdown::Trigger,
    relay: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn start_anycast_node() -> AnycastNode {
    start_anycast_node_with_limits(64, moq_relay::Size::from(4 << 10)).await
}

async fn start_anycast_node_with_limits(
    push_groups: usize,
    push_buffer: moq_relay::Size,
) -> AnycastNode {
    let dir = tempfile::tempdir().expect("tempdir");
    let mesh = mesh_files(dir.path());
    let signing = SigningKey::generate(Algorithm::EdDSA, None).expect("signing key");
    let auth_key = dir.path().join("auth.jwk");
    signing
        .verifying()
        .expect("verifying key")
        .to_file(&auth_key)
        .expect("write auth key");
    let identity = mesh.nodes.get("local").expect("local identity");
    let mut cli = node_cli(identity, &mesh, &auth_key);
    cli.kixel = Some(true);
    let mut config = cli.resolve().expect("resolve anycast node");
    config.relay.kixel.client.pushes = 128;
    config.relay.kixel.client.push_groups = push_groups;
    config.relay.kixel.client.push_buffer = push_buffer;
    let node = start_node(config).await;
    AnycastNode {
        _dir: dir,
        root: mesh.root,
        signing,
        origin: node.origin,
        public: node.public,
        trigger: node.trigger,
        relay: node.relay,
    }
}

async fn stop_anycast_node(node: AnycastNode) {
    node.trigger.start();
    node.relay
        .await
        .expect("relay task")
        .expect("relay shutdown");
}

fn anycast_jwt(signing: &SigningKey, push: bool, listen: bool) -> String {
    let mut claims = Claims::default().with_root("tenant-a");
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
    let client = tenant_client(&node.root, jwt);
    let url: url::Url = format!("https://localhost:{}/tenant-a", node.public.port())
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
    #[allow(deprecated)]
    source
        .append_group(Frame::new(moq_net::Timestamp::ZERO, payload))
        .expect("anycast group")
        .finish()
        .expect("finish anycast group");
    #[allow(deprecated)]
    let finished = source.clone().finish().expect("finish anycast source");
    (source, finished)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_pushes_reach_one_listener_without_broadcast_announcements() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node().await;
    let mut routes = node.origin.consume().routes();
    let (listener_link, listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("ingest").expect("listener path"),
        ))
        .expect("listener claim");

    let mut producers = Vec::new();
    for index in 0..3 {
        let (link, port, _switch) = anycast_link(&node, &anycast_jwt(&node.signing, true, false))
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
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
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
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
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

    assert!(
        kio::clock::timeout(Duration::from_millis(100), routes.next())
            .await
            .is_err(),
        "push tracks are absent from broadcast route announcements"
    );
    drop(producers);
    drop(producer_link);
    drop(backup_link);
    stop_anycast_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_buffer_bounds_pending_groups() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node_with_limits(128, moq_relay::Size::from(4 << 10)).await;
    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("buffered").expect("listener path"),
        ))
        .expect("listener claim");
    let (_producer_link, producer_port, _producer_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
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
        #[allow(deprecated)]
        source
            .append_group(Frame::new(
                moq_net::Timestamp::from_millis(index as u64).expect("timestamp"),
                vec![index as u8; 16 << 10],
            ))
            .expect("buffered group")
            .finish()
            .expect("finish buffered group");
    }
    let mut finished = Vec::new();
    for source in sources {
        #[allow(deprecated)]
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
    stop_anycast_node(node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anycast_push_and_listen_grants_are_directional() {
    moq_tokio::crypto::install_default();
    kio::clock::host_time();
    let node = start_anycast_node().await;

    let (_listener_link, _listener_port, listener_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
            .await
            .expect("listener link");
    let _listener = listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused").expect("listener path"),
        ))
        .expect("listener claim");
    let (_publisher_link, publisher_port, _publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, false, true))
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
        anycast_link(&node, &anycast_jwt(&node.signing, true, false))
            .await
            .expect("push-only listener link");
    let _denied_listener = denied_listener_switch
        .listen(push::Claim::new(
            moq_net::Path::new("refused-listen").expect("denied listener path"),
        ))
        .expect("denied listener claim");
    let (_all_publisher_link, all_publisher_port, _all_publisher_switch) =
        anycast_link(&node, &anycast_jwt(&node.signing, true, true))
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
    stop_anycast_node(node).await;
}
