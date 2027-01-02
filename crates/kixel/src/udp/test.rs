use super::*;
use crate::proxy::PROXY_DIAL_TIMEOUT;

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
    let socket =
        Arc::new(Socket::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind socket")).unwrap());
    let client = socket.io.local_addr().expect("client address");
    let (_guards, mut warnings) = crate::test::UdpWarnings::collect();
    let sessions = Sessions::default();
    let (receive, first) = dispatch(&sessions, client, vec![]).unwrap();
    receive.accept(dialed, first).unwrap();
    let bridge = tokio::spawn(bridge_flow_socket(socket.clone(), receive));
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
    socket.io.send_to(b"marker", client).await.expect("marker");
    let mut packet = [0; 128];
    let (size, _) = socket
        .io
        .recv_from(&mut packet)
        .await
        .expect("receive marker");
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
    let socket =
        Arc::new(Socket::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind socket")).unwrap());
    let client = "127.0.0.1:1".parse().unwrap();
    let sessions = Sessions::default();
    let (receive, first) = dispatch(&sessions, client, vec![]).unwrap();
    receive.accept(dialed, first).unwrap();
    let start = Instant::now();
    bridge_flow_socket(socket, receive)
        .await
        .expect("idle flow closes cleanly");
    assert!(start.elapsed() >= UDP_IDLE_TIMEOUT);
    assert_eq!(sessions.len(), 0);
    let (_, first) = dispatch(&sessions, client, vec![1]).unwrap();
    assert_eq!(first, [1]);
    drop(accepted);
}

#[tokio::test]
async fn dispatch_racing_a_failed_flush_sees_the_closed_flow_before_worker_drop() {
    kio::clock::host_time();
    let (switch, _timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("flush").unwrap();
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .unwrap();
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    let mut dialing = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let peer = acceptor.accept().await.accept();
    let live = Live::new(kio::wait(|w| dialing.poll_accepted(w)).await.unwrap());
    let addr = "127.0.0.1:1".parse().unwrap();
    let sessions = Sessions::default();
    let (worker, first) = dispatch(&sessions, addr, vec![1]).unwrap();
    assert!(dispatch(&sessions, addr, vec![2]).is_none());
    live.send(first, Some(addr)).unwrap();
    drop(peer);
    // Stop the worker between returning the failed second send and
    // retiring its registration. A listener can still upgrade it here.
    assert!(worker.client.publish(live, addr).is_err());
    assert!(dispatch(&sessions, addr, vec![3]).is_none());
    assert!(worker.client.flow.get().is_some());
    drop(worker);
    let (_, fresh) = dispatch(&sessions, addr, vec![4]).unwrap();
    assert_eq!(fresh, [4]);
}

#[tokio::test]
async fn registration_reaps_on_panic_and_cancel_and_never_removes_a_replacement() {
    let client = "127.0.0.1:1".parse().unwrap();
    let sessions = Sessions::default();
    let (worker, _) = dispatch(&sessions, client, vec![1]).unwrap();
    assert!(dispatch(&sessions, client, vec![2]).is_none());
    let failed = tokio::spawn(async move {
        let _worker = worker;
        panic!("session failed");
    })
    .await;
    assert!(failed.unwrap_err().is_panic());
    assert_eq!(sessions.len(), 0);
    let (worker, first) = dispatch(&sessions, client, vec![3]).unwrap();
    assert_eq!(first, [3]);
    assert_eq!(worker.client.handshake.lock().accept(), None);
    worker.client.activity.last.store(Activity::CLOSED, Relaxed);
    let (next, _) = dispatch(&sessions, client, vec![4]).unwrap();
    drop(worker);
    assert_eq!(sessions.len(), 1);
    let task = tokio::spawn(async move {
        let _next = next;
        std::future::pending::<()>().await
    });
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(sessions.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn traffic_extends_idle_without_resetting_the_timer() {
    let activity = Activity::new();
    let mut idle = std::pin::pin!(activity.idle());
    assert!(futures_util::poll!(&mut idle).is_pending());
    time::advance(UDP_IDLE_TIMEOUT / 2).await;
    assert!(activity.touch());
    time::advance(UDP_IDLE_TIMEOUT / 2).await;
    assert!(futures_util::poll!(&mut idle).is_pending());
    idle.await;
    assert_eq!(activity.origin.elapsed(), UDP_IDLE_TIMEOUT * 3 / 2);
    assert!(!activity.touch());
}

proptest::proptest! {
    #[test]
    fn handshake_matches_single_pending_packet(
        packets in proptest::collection::vec(proptest::num::u8::ANY, 1..100),
        accepted in 0..100usize,
    ) {
        use kixel_proxy::Dispatch;
        let mut session = kixel_proxy::Session::dialing();
        let mut pending = None;
        for (i, byte) in packets.iter().enumerate() {
            if i == accepted {
                proptest::prop_assert_eq!(session.accept(), pending.take());
            }
            let action = session.dispatch(vec![*byte]);
            if i >= accepted {
                proptest::prop_assert_eq!(action, Dispatch::Send(vec![*byte]));
            } else if pending.is_some() {
                proptest::prop_assert_eq!(action, Dispatch::Full);
            } else {
                proptest::prop_assert_eq!(action, Dispatch::Queued);
                pending = Some(vec![*byte]);
            }
        }
        proptest::prop_assert_eq!(session.accept(), pending);
    }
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
    assert_eq!(target.socket().io.peer_addr().unwrap(), second);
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
    assert_eq!(target.socket().io.peer_addr().unwrap(), first);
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
        assert_eq!(target.socket().io.peer_addr().unwrap(), first);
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn socket_batches_preserve_gro_segments_empty_packets_and_mixed_sizes() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let rx = Socket::new(UdpSocket::bind(bind).await.unwrap()).unwrap();
        let dst = rx.io.local_addr().unwrap();
        for connected in [false, true] {
            let tx = UdpSocket::bind(bind).await.unwrap();
            let src = tx.local_addr().unwrap();
            if connected {
                tx.connect(dst).await.unwrap();
            }
            let tx = Socket::new(tx).unwrap();
            for sizes in [vec![64; WIDTH], vec![0, 1, 0, 1500, 7], vec![1200; WIDTH]] {
                let packets: Vec<_> = sizes
                    .into_iter()
                    .enumerate()
                    .map(|(i, size)| Bytes::from(vec![i as u8; size]))
                    .collect();
                assert_eq!(
                    tx.send(&packets, (!connected).then_some(dst))
                        .await
                        .unwrap(),
                    packets.len()
                );
                let mut received = Vec::new();
                time::timeout(PROXY_DIAL_TIMEOUT, async {
                    while received.len() < packets.len() {
                        rx.receive(|addr, packet| {
                            assert_eq!(addr, src);
                            received.push(packet.to_vec());
                            Ok(())
                        })
                        .await
                        .unwrap();
                    }
                })
                .await
                .unwrap();
                assert_eq!(received, packets);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_ipv6_oversize_never_becomes_a_truncated_valid_packet() {
    let rx = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
    let tx = UdpSocket::bind("[::1]:0").await.unwrap();
    tx.connect(rx.io.local_addr().unwrap()).await.unwrap();
    tx.send(&vec![0; UDP_MAX_PACKET + 1]).await.unwrap();
    // A drop alone cannot qualify as a reply and disable ICMP failover.
    rx.io.readable().await.unwrap();
    assert!(futures_util::poll!(std::pin::pin!(rx.receive(|_, _| unreachable!()))).is_pending());
    tx.send(b"marker").await.unwrap();
    let mut saw_marker = false;
    time::timeout(PROXY_DIAL_TIMEOUT, async {
        while !saw_marker {
            rx.receive(|_, packet| {
                assert_eq!(packet, b"marker");
                saw_marker = true;
                Ok(())
            })
            .await
            .unwrap();
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn source_port_zero_is_a_drop_marker_even_with_an_empty_payload() {
    let mut received = Vec::new();
    for port in [0, 1234] {
        let mut meta = kuic_sock::udp::RecvMeta::default();
        meta.addr = SocketAddr::from(([127, 0, 0, 1], port));
        socket::linux::deliver_message(&meta, &[], &mut |addr, packet| {
            assert!(packet.is_empty());
            received.push(addr.port());
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(received, [1234]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn initial_burst_keeps_its_tail_after_icmp_failover() {
    kio::clock::host_time();
    let dead = UdpSocket::bind("[::1]:0").await.unwrap();
    let first = dead.local_addr().unwrap();
    dead.connect(first).await.unwrap();
    let service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = TargetSocket::connect([first, service.local_addr().unwrap()].into_iter())
        .await
        .unwrap();
    let (switch, _timers) = kixel_net::datagram::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("burst").unwrap();
    let acceptor = switch
        .accept(kixel_net::stream::Claim::new(path.clone()))
        .unwrap();
    let dial = kixel_net::stream::Dial::new(path).with_protocol("udp");
    let mut dialing = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let accepted = acceptor.accept().await.accept();
    let flow = kio::wait(|w| dialing.poll_accepted(w)).await.unwrap();
    for id in 0..8 {
        flow.send(vec![id; 64]).unwrap();
    }
    let task = tokio::spawn(run_expose_flow(accepted, target));
    time::timeout(PROXY_DIAL_TIMEOUT, async {
        let mut buf = [0; 65];
        // Depending on which direction observes ICMP, the first packet
        // can be replayed or lost. The remaining seven must arrive.
        let mut next = 1;
        while next < 8 {
            let n = service.recv(&mut buf).await.unwrap();
            if next == 1 && buf[..n] == [0; 64] {
                continue;
            }
            assert_eq!(buf[..n], [next; 64]);
            next += 1;
        }
    })
    .await
    .unwrap();
    drop(flow);
    task.await.unwrap().unwrap();
}
