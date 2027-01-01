use super::*;

#[test]
fn endpoint_protocols_are_explicit_and_normalized() {
    assert!(is_udp(None, "udp://127.0.0.1:1").unwrap());
    assert!(is_udp(Some("udp"), "127.0.0.1:1").unwrap());
    assert!(!is_udp(Some("tcp"), "127.0.0.1:1").unwrap());
    assert_eq!(address("udp://127.0.0.1:1"), "127.0.0.1:1");
    assert_eq!(
        with_protocol("127.0.0.1:1".into(), Some("udp")).unwrap(),
        "udp://127.0.0.1:1"
    );
    assert_eq!(
        with_protocol("tcp://127.0.0.1:1".into(), Some("tcp")).unwrap(),
        "127.0.0.1:1"
    );
    assert_eq!(
        with_protocol("tcp://127.0.0.1:1".into(), None).unwrap(),
        "127.0.0.1:1"
    );
    assert!(with_protocol("127.0.0.1:1".into(), Some("sctp")).is_err());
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
    let (_send, receive) = mpsc::channel(1);
    let bridge = tokio::spawn(bridge_flow_socket(
        dialed,
        socket.clone(),
        client,
        receive,
        Duration::from_secs(1),
    ));
    accepted
        .send(vec![0_u8; UDP_MAX_PACKET + 1])
        .expect("queue oversized packet");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), socket.recv_from(&mut [0; 128]))
            .await
            .is_err(),
        "oversized packet reached the local client"
    );
    bridge.abort();
}

#[tokio::test]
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
    let (_send, receive) = mpsc::channel(1);
    bridge_flow_socket(
        dialed,
        socket,
        "127.0.0.1:1".parse().expect("client address"),
        receive,
        Duration::from_millis(1),
    )
    .await
    .expect("idle flow closes cleanly");
    drop(accepted);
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
        assert_eq!(replacement.try_recv().unwrap(), [4]);
    }
    assert!(matches!(
        replacement.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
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
        PacketAction::Retry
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
    target.replied = true;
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
