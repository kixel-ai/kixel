use super::*;
use crate::proxy::PROXY_DIAL_TIMEOUT;

const UDP_SESSION_QUEUE: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_MAX_PACKET: usize = 65_507;

#[test]
fn udp_budgets_match_the_socket_contract() {
    assert_eq!(idle_timeout(), UDP_IDLE_TIMEOUT);
    assert_eq!(max_packet(), UDP_MAX_PACKET);
    assert!(fits_packet(UDP_MAX_PACKET));
    assert!(!fits_packet(UDP_MAX_PACKET + 1));
}

#[tokio::test]
async fn oversized_packets_are_dropped_before_flow_send() {
    kio::clock::host_time();
    let (switch, timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = moq_net::Path::new("oversized").expect("path");
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .expect("claim");
    let mut dialing = kio::wait(|waiter| {
        switch.poll_dial(
            &kixel_net::stream::Dial::new(path.clone()).with_protocol("udp"),
            waiter,
        )
    })
    .await
    .expect("dial");
    let incoming = acceptor.accept().await;
    let accepted = incoming.accept();
    let dialed = kio::wait(|waiter| dialing.poll_accepted(waiter))
        .await
        .expect("accepted");
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind socket"));
    let client = socket.local_addr().expect("client address");
    let (_guards, mut warnings) = crate::test::UdpWarnings::collect();
    let mut sessions = Sessions::default();
    let (_, receive) = sessions.dispatch(client, vec![]).unwrap();
    let bridge = tokio::spawn(bridge_flow_socket(dialed, socket.clone(), client, receive));
    accepted
        .send(vec![0_u8; UDP_MAX_PACKET + 1])
        .expect("queue oversized packet");
    // A dropped flow still delivers what it holds before it ends the bridge, so
    // whatever the bridge sent the client is queued ahead of this marker.
    drop(accepted);
    bridge
        .await
        .expect("bridge task")
        .expect("bridge outlives an oversized packet");
    // The kernel would refuse the packet too, so check that it never got there.
    let warning = warnings
        .try_recv()
        .expect("oversized packet was not dropped");
    assert!(warning.contains("dropping oversized UDP datagram"));
    socket.send_to(b"marker", client).await.expect("marker");
    let mut packet = [0; 128];
    let (size, _) = socket.recv_from(&mut packet).await.expect("receive marker");
    assert_eq!(
        &packet[..size],
        b"marker",
        "oversized packet reached the local client"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_flow_is_evicted_without_local_traffic() {
    kio::clock::host_time();
    let (switch, timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    tokio::spawn(timers.run());
    let path = moq_net::Path::new("idle").expect("path");
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .expect("claim");
    let mut dialing = kio::wait(|waiter| {
        switch.poll_dial(
            &kixel_net::stream::Dial::new(path.clone()).with_protocol("udp"),
            waiter,
        )
    })
    .await
    .expect("dial");
    let incoming = acceptor.accept().await;
    let accepted = incoming.accept();
    let dialed = kio::wait(|waiter| dialing.poll_accepted(waiter))
        .await
        .expect("accepted");
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind socket"));
    let client = "127.0.0.1:1".parse().unwrap();
    let mut sessions = Sessions::default();
    let (_, receive) = sessions.dispatch(client, vec![]).unwrap();
    let start = Instant::now();
    bridge_flow_socket(dialed, socket, client, receive)
        .await
        .expect("idle flow closes cleanly");
    assert!(start.elapsed() >= UDP_IDLE_TIMEOUT);
    let (first, _) = sessions.dispatch(client, vec![1]).unwrap();
    assert_eq!(first, [1]);
    drop(accepted);
}

#[test]
fn dispatch_wakes_only_the_current_worker() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let client = "127.0.0.1:1".parse().unwrap();
    let mut sessions = Sessions::default();
    let (_, mut worker) = sessions.dispatch(client, vec![1]).unwrap();
    let stale = Arc::new(WakeCount::default());
    let current = Arc::new(WakeCount::default());
    assert!(worker.poll_recv(&stale.clone().into()).is_pending());
    assert!(worker.poll_recv(&current.clone().into()).is_pending());
    assert!(sessions.dispatch(client, vec![2]).is_none());
    assert_eq!(stale.0.load(Ordering::Relaxed), 0);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(worker.poll_recv(Waker::noop()), Poll::Ready(vec![2]));

    assert!(worker.poll_recv(&current.clone().into()).is_pending());
    drop(worker);
    let (_, mut replacement) = sessions.dispatch(client, vec![3]).unwrap();
    assert!(sessions.dispatch(client, vec![4]).is_none());
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert_eq!(replacement.poll_recv(Waker::noop()), Poll::Ready(vec![4]));
}

#[tokio::test]
async fn sessions_reuse_every_slot_after_close_or_panic_and_keep_the_first_packet() {
    let mut sessions = Sessions::default();
    let client = |n: usize| SocketAddr::from(([127, 0, 0, 1], n as u16));
    let mut receivers = Vec::new();
    for i in 0..UDP_MAX_SESSIONS {
        receivers.push(sessions.dispatch(client(i), vec![1]).unwrap().1);
    }
    assert!(
        sessions
            .dispatch(client(UDP_MAX_SESSIONS), vec![2])
            .is_none()
    );
    assert!(
        sessions
            .dispatch(client(UDP_MAX_SESSIONS - 1), vec![9])
            .is_none()
    );
    let rx = receivers.pop().unwrap();
    let failed = tokio::spawn(async move {
        let _rx = rx;
        panic!("session failed");
    })
    .await;
    assert!(failed.unwrap_err().is_panic());
    let (packet, mut replacement) = sessions
        .dispatch(client(UDP_MAX_SESSIONS - 1), vec![3])
        .unwrap();
    assert_eq!(packet, [3]);
    for _ in 0..UDP_SESSION_QUEUE {
        assert!(
            sessions
                .dispatch(client(UDP_MAX_SESSIONS - 1), vec![4])
                .is_none()
        );
    }
    assert!(
        sessions
            .dispatch(client(UDP_MAX_SESSIONS - 1), vec![5])
            .is_none()
    );
    for _ in 0..UDP_SESSION_QUEUE {
        assert_eq!(replacement.poll_recv(Waker::noop()), Poll::Ready(vec![4]));
    }
    assert!(replacement.poll_recv(Waker::noop()).is_pending());
    drop(receivers);
    assert_eq!(
        sessions
            .dispatch(client(UDP_MAX_SESSIONS), vec![6])
            .unwrap()
            .0,
        [6]
    );
    drop(replacement);
    sessions.retain_open();
    assert!(sessions.entries.is_empty());
}

#[tokio::test(start_paused = true)]
async fn stalled_udp_setup_is_refused_before_answer_deadline() {
    kio::clock::host_time();
    let (switch, _timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("stall").unwrap();
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .unwrap();
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    let mut dialing = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let incoming = acceptor.accept().await;
    let start = Instant::now();
    expose_udp(incoming, std::future::pending())
        .await
        .unwrap_err();
    assert!(start.elapsed() < PROXY_DIAL_TIMEOUT);
    assert_eq!(
        kio::wait(|w| dialing.poll_accepted(w)).await.unwrap_err(),
        kixel_net::stream::Error::Refused(RefuseCode::REFUSED)
    );
}

#[tokio::test]
async fn target_never_revisits_a_refused_address_or_switches_after_a_reply() {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = a.local_addr().unwrap();
    let second = b.local_addr().unwrap();
    let mut target = TargetSocket::connect([first, second, first].into_iter())
        .await
        .unwrap();
    let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(matches!(
        target.on_error(refused()).await.unwrap(),
        PacketAction::Retry(_)
    ));
    assert_eq!(target.socket.peer_addr().unwrap(), second);
    assert!(target.send(b"next").await.unwrap());
    assert!(matches!(
        target.on_error(refused()).await.unwrap(),
        PacketAction::End
    ));
    let mut target = TargetSocket::connect([first, second].into_iter())
        .await
        .unwrap();
    target.targets.reply();
    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
    ] {
        assert!(matches!(
            target.on_error(kind.into()).await.unwrap(),
            PacketAction::Drop
        ));
    }
    #[cfg(unix)]
    assert!(transient_packet(&io::Error::from_raw_os_error(
        libc::EMSGSIZE
    )));
    assert_eq!(target.socket.peer_addr().unwrap(), first);
    assert!(
        target
            .on_error(io::ErrorKind::PermissionDenied.into())
            .await
            .is_err()
    );
}

// Linux sends a port-unreachable ICMP for a connected UDP listener that
// filters our source. Keep the ports reserved throughout both flows.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn dual_stack_exhaustion_ends_flow_and_next_flow_replays_to_live_service() {
    kio::clock::host_time();
    let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
    let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = v6.local_addr().unwrap();
    let second = v4.local_addr().unwrap();
    v6.connect(first).await.unwrap();
    v4.connect(second).await.unwrap();
    let (switch, _timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("fallback").unwrap();
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .unwrap();
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    for last in [second, service.local_addr().unwrap()] {
        let mut dialing = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
        let incoming = acceptor.accept().await;
        let target = TargetSocket::connect([first, last].into_iter())
            .await
            .unwrap();
        assert_eq!(target.socket.peer_addr().unwrap(), first);
        let task = tokio::spawn(run_expose_flow(incoming.accept(), target));
        let flow = kio::wait(|w| dialing.poll_accepted(w)).await.unwrap();
        flow.send(b"ping".to_vec()).unwrap();
        time::timeout(PROXY_DIAL_TIMEOUT, async {
            if last == second {
                assert!(kio::wait(|w| flow.poll_recv(w)).await.unwrap().is_none());
            } else {
                let mut packet = [0; 16];
                let (size, addr) = service.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..size], b"ping");
                service.send_to(b"pong", addr).await.unwrap();
                assert_eq!(
                    &kio::wait(|w| flow.poll_recv(w)).await.unwrap().unwrap()[..],
                    b"pong"
                );
            }
        })
        .await
        .unwrap();
        drop(flow);
        task.await.unwrap().unwrap();
    }
}

proptest::proptest! {
    #[test]
    fn packet_bound_and_protocol_match(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..8),
        size in 0..=2*UDP_MAX_PACKET
    ) {
        proptest::prop_assert_eq!(kixel_proxy::fits_packet(size), size <= UDP_MAX_PACKET);
        proptest::prop_assert_eq!(kixel_proxy::supports_udp(&bytes), bytes == b"udp");
    }

    #[test]
    fn failover_follows_first_occurrences(
        ip in proptest::num::u128::ANY,
        peers in proptest::collection::vec((0..2u8,0..3u16,0..2u32,0..2u32), 0..128),
        reply in 0..16usize,
    ) {
        use kixel_proxy::{PacketAction as Action, SocketError};
        let addresses: Vec<_> = peers.into_iter().map(|(family, port, flow, scope)| {
            if family == 0 {
                SocketAddr::from(((ip as u32).to_be_bytes(), port))
            } else {
                std::net::SocketAddrV6::new(ip.into(), port, flow, scope).into()
            }
        }).collect();
        let mut actual = Targets::new(addresses.iter().copied().map(encode).collect());
        let mut seen = std::collections::HashSet::new();
        let mut expected = addresses.into_iter().filter(|addr| seen.insert(*addr));
        proptest::prop_assert_eq!(actual.next_target().map(decode), expected.next());
        for i in 0..=reply {
            proptest::prop_assert!(actual.awaiting_reply());
            let kind = if i % 2 == 0 {SocketError::Refused} else {SocketError::Reset};
            let action = actual.packet_error(kind, false).unwrap();
            match expected.next() {
                Some(addr) => proptest::prop_assert_eq!(action, Action::Retry(encode(addr))),
                None => proptest::prop_assert_eq!(action, Action::End),
            }
        }
        actual.reply();
        proptest::prop_assert!(!actual.awaiting_reply());
        for kind in [SocketError::Refused, SocketError::Reset] {
            proptest::prop_assert_eq!(actual.packet_error(kind, false), Some(Action::Drop));
        }
        proptest::prop_assert_eq!(actual.next_target().map(decode), expected.next());
    }
}
