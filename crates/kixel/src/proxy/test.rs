use super::*;
use kixel_net::stream;

#[tokio::test(start_paused = true)]
async fn stalled_tcp_setup_is_refused_before_answer_deadline() {
    kio::clock::host_time();
    let (switch, _timers) = stream::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("stall").unwrap();
    let acceptor = switch.accept(stream::Claim::new(path.clone())).unwrap();
    let dial = stream::Dial::new(path);
    let mut dialed = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let incoming = acceptor.accept().await;
    let start = tokio::time::Instant::now();
    expose_tcp(incoming, std::future::pending()).await;
    assert!(start.elapsed() < PROXY_DIAL_TIMEOUT);
    assert_eq!(
        dialed.answer.accepted().await.unwrap_err(),
        stream::Error::Refused(RefuseCode::REFUSED)
    );
}

#[cfg(unix)]
#[test]
fn resource_errors_are_transient() {
    for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
        assert!(resource_exhausted(&io::Error::from_raw_os_error(code)));
    }
    assert!(!resource_exhausted(&io::Error::from_raw_os_error(
        libc::EBADF
    )));
}

#[test]
fn only_two_successful_half_closes_allow_fin() {
    for request in [Ok(()), Err(())] {
        for response in [Ok(()), Err(())] {
            assert_eq!(
                kixel_proxy::needs_zero_linger_rst(request.is_ok(), response.is_ok()),
                request.and(response).is_err()
            );
        }
    }
    let budgets = kixel_proxy::timeouts();
    assert_eq!(Duration::from_secs(budgets.dial), PROXY_DIAL_TIMEOUT);
    assert_eq!(Duration::from_secs(budgets.target), PROXY_DIAL_TIMEOUT / 2);
}

proptest::proptest! {
    #[test]
    fn fd_headroom_reserves_non_proxy_descriptors(
        nofile in 0usize..1_000_000,
        listeners in 0usize..64,
        dial_listeners in 0usize..64,
    ) {
        let reserved = kixel_proxy::reserved_fds(nofile, listeners, dial_listeners);
        let expected_base = (nofile / 8).clamp(64, 256);
        let expected_reserved = expected_base
            .saturating_add(listeners)
            .saturating_add(dial_listeners);
        proptest::prop_assert_eq!(reserved, expected_reserved);
        let headroom = kixel_proxy::fd_headroom(nofile, listeners, dial_listeners);
        proptest::prop_assert_eq!(headroom, nofile.saturating_sub(expected_reserved));
        if headroom > 0 {
            proptest::prop_assert!(headroom + expected_reserved <= nofile);
        }
    }

    #[test]
    fn fd_budget_matches_owned_semaphore(
        limit in 0usize..64,
        ops in proptest::collection::vec(0..4u8, 0..256),
    ) {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(limit));
        let mut held = Vec::new();
        let budget = FdBudget::new(limit);
        for op in ops.into_iter().chain(std::iter::repeat_n(1, limit + 1)) {
            if op == 0 {
                held.pop();
            } else {
                let acquired = semaphore.clone().try_acquire_owned();
                let guard = budget.try_acquire();
                proptest::prop_assert_eq!(guard.is_some(), acquired.is_ok());
                if let Ok(permit) = acquired {
                    held.push((permit, guard.unwrap()));
                }
            }
            proptest::prop_assert_eq!(budget.active(), held.len());
        }
        proptest::prop_assert_eq!(budget.limit(), limit);
    }

    #[test]
    fn connect_errors_classify_exhaustion_as_no_capacity(code in -1..=12000i32) {
        let error = io::Error::from_raw_os_error(code);
        let exhausted = resource_exhausted(&error);
        let expected = if exhausted {
            ConnectRefuse::NoCapacity
        } else {
            ConnectRefuse::Refused
        };
        proptest::prop_assert_eq!(kixel_proxy::connect_error(exhausted), expected);
    }

    #[test]
    fn accept_errors_match_platform_policy(code in -1..=12000i32) {
        use kixel_proxy::AcceptAction;
        let error = io::Error::from_raw_os_error(code);
        let exhausted = resource_exhausted(&error);
        let expected = match error.kind() {
            io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset | io::ErrorKind::WouldBlock => AcceptAction::Transient,
            _ if exhausted => AcceptAction::ResourceExhausted(100),
            _ => AcceptAction::Fatal,
        };
        proptest::prop_assert_eq!(kixel_proxy::accept_error(socket_error(&error), exhausted), expected);
    }

    #[test]
    fn tcp_protocol_accepts_empty_and_tcp_only(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..8),
    ) {
        proptest::prop_assert_eq!(
            kixel_proxy::supports_tcp(&bytes),
            bytes.is_empty() || bytes == b"tcp"
        );
    }
}

#[test]
fn supports_tcp_matches_known_protocol_tags() {
    assert!(kixel_proxy::supports_tcp(b""));
    assert!(kixel_proxy::supports_tcp(b"tcp"));
    assert!(!kixel_proxy::supports_tcp(b"TCP"));
    assert!(!kixel_proxy::supports_tcp(b"udp"));
    assert!(!kixel_proxy::supports_tcp(b"http"));
    assert!(!kixel_proxy::supports_tcp(b"tcp\0"));
}

#[test]
fn early_data_budget_tracks_smallest_replay_buffer() {
    let default = kixel_net::stream::Limits::default().buffer;
    let mut config = moq_relay::kixel::Config::default();
    assert_eq!(early_data_budget(&config), default);

    config.client.buffer = moq_relay::Size::from(16 * 1024);
    assert_eq!(early_data_budget(&config), 16 * 1024);

    config.peer.buffer = moq_relay::Size::from(8 * 1024);
    assert_eq!(early_data_budget(&config), 8 * 1024);

    config.client.buffer = moq_relay::Size::from((default as u64) * 2);
    config.peer.buffer = moq_relay::Size::from((default as u64) * 2);
    assert_eq!(early_data_budget(&config), default);
}

#[tokio::test]
async fn expose_tcp_refuses_emfile_with_no_capacity() {
    kio::clock::host_time();
    let (switch, _timers) = stream::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("emfile").unwrap();
    let acceptor = switch.accept(stream::Claim::new(path.clone())).unwrap();
    let dial = stream::Dial::new(path);
    let mut dialed = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let incoming = acceptor.accept().await;
    #[cfg(unix)]
    let error = io::Error::from_raw_os_error(libc::EMFILE);
    #[cfg(not(unix))]
    let error = io::Error::new(io::ErrorKind::OutOfMemory, "emfile");
    expose_tcp(incoming, async move { Err(error) }).await;
    assert_eq!(
        dialed.answer.accepted().await.unwrap_err(),
        stream::Error::Refused(RefuseCode::NO_CAPACITY)
    );
}

#[tokio::test(start_paused = true)]
async fn fd_budget_parks_until_release_and_respects_fallback() {
    let budget = FdBudget::new(2);
    let g1 = budget.try_acquire().unwrap();
    let g2 = budget.try_acquire().unwrap();
    assert!(budget.try_acquire().is_none());

    let wait_budget = budget.clone();
    let waiter = tokio::spawn(async move {
        wait_budget.wait_available().await;
        wait_budget.acquire().await
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());

    let epoch = budget.release_epoch();
    let release_budget = budget.clone();
    let release_waiter = tokio::spawn(async move {
        release_budget
            .wait_release_since(epoch, Duration::from_secs(10))
            .await;
    });
    tokio::task::yield_now().await;
    assert!(!release_waiter.is_finished());

    drop(g1);
    let g3 = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter woke on release")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), release_waiter)
        .await
        .expect("release_waiter woke on release")
        .unwrap();
    assert_eq!(budget.active(), 2);

    // Without a release, wait_release_since waits the bounded fallback instead of spinning.
    let epoch = budget.release_epoch();
    let start = tokio::time::Instant::now();
    budget
        .wait_release_since(epoch, Duration::from_millis(100))
        .await;
    assert!(start.elapsed() >= Duration::from_millis(100));

    drop((g2, g3));
    assert_eq!(budget.active(), 0);
}

#[test]
fn stalled_small_reads_pack_into_existing_slabs_without_amplification() {
    // Simulate 40 Ethernet-sized (1,448 B) segments arriving while the peer
    // is stalled and pinning every frozen Bytes slice in the pipe. Packing
    // into the slab tail must keep every slice inside a single 64 KiB backing
    // allocation instead of allocating a new 64 KiB slab per segment.
    let mut copier = TcpToTunnel::new();
    let mut pinned = Vec::new();
    let mut base_ranges: Vec<(usize, usize)> = Vec::new();
    for i in 0..40usize {
        copier.ensure_slab(TCP_READ_CHUNK);
        let cap = copier.slab.capacity().min(TCP_READ_CHUNK);
        assert!(cap >= 1448);
        copier.slab.extend_from_slice(&vec![i as u8; 1448]);
        let chunk = copier.slab.split().freeze();
        let addr = chunk.as_ptr() as usize;
        if !base_ranges.iter().any(|&(lo, hi)| addr >= lo && addr < hi) {
            base_ranges.push((addr, addr + TCP_READ_CHUNK));
        }
        pinned.push(chunk);
    }
    assert_eq!(
        base_ranges.len(),
        1,
        "40 x 1448 B (57,920 B) reads must pack into a single 64 KiB slab, got {} allocations",
        base_ranges.len()
    );
    // Once all pinned slices drop, ensure_slab reclaims the slab to full 64 KiB in place.
    drop(pinned);
    copier.ensure_slab(TCP_READ_CHUNK);
    assert_eq!(copier.slab.capacity(), TCP_READ_CHUNK);
}

#[tokio::test]
async fn both_ready_directions_progress_with_one_io_per_poll() {
    use tokio::io::AsyncWriteExt;
    use tokio::task::coop;

    kio::clock::host_time();
    let (switch, _timers) = stream::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("duplex").unwrap();
    let acceptor = switch.accept(stream::Claim::new(path.clone())).unwrap();
    let dial = stream::Dial::new(path);
    let mut dialed = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let (mut reply, _request) = acceptor.accept().await.accept();
    let recv = dialed.answer.accepted().await.unwrap();
    assert_eq!(
        reply.poll_write(&kio::Waiter::noop(), b"r"),
        Poll::Ready(Ok(1))
    );
    reply.finish().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let mut tcp = ProxyTcp::new(listener.accept().await.unwrap().0).unwrap();
    client.write_all(b"q").await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(tcp.stream.peek(&mut [0]).await.unwrap(), 1);
    tcp.stream.writable().await.unwrap();

    // Spawn so Tokio gives us a cooperative budget. Both the request and
    // its FIN can spend the last unit before the reply gets a write.
    tokio::spawn(async move {
        {
            let mut bridge = std::pin::pin!(bridge_tcp_tunnel_with(
                &mut tcp,
                TcpToTunnel::new(),
                None,
                dialed.send,
                recv,
            ));
            for _ in 0..2 {
                tokio::task::yield_now().await;
                std::future::poll_fn(|cx| {
                    loop {
                        let Poll::Ready(permit) = coop::poll_proceed(cx) else {
                            panic!("expected a fresh budget")
                        };
                        if !coop::has_budget_remaining() {
                            break; // Dropping this permit restores exactly one unit.
                        }
                        permit.made_progress();
                    }
                    assert!(bridge.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
        }
        assert!(tcp.tunnel_eof, "busy TCP input starved the ready reply");
    })
    .await
    .unwrap();
}

#[test]
fn proxy_budget_counts_live_fds_listeners_and_pending_accepts() {
    let mut config = ProxyConfig::default();
    let path = moq_net::Path::new("test").unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let budget = |config: &ProxyConfig, nofile, open| {
        config.fd_budget(Some(nofile), open).map(|b| b.limit())
    };
    assert_eq!(budget(&config, 64, 10).unwrap(), 0);
    config.dial.push(DialMapping {
        protocol: ProxyProtocol::Udp,
        bind,
        path: path.clone(),
    });
    assert_eq!(budget(&config, 75, 10).unwrap(), 0);
    config.dial.push(DialMapping {
        protocol: ProxyProtocol::Tcp,
        bind,
        path: path.clone(),
    });
    // Ten open, two listeners, one racing accept, 64 spare and one worker.
    assert_eq!(budget(&config, 78, 10).unwrap(), 1);
    let error = budget(&config, 77, 10).unwrap_err().to_string();
    assert!(
        error.contains("RLIMIT_NOFILE=77") && error.contains("need at least 78"),
        "{error}"
    );
    assert_eq!(budget(&config, 4096, 384).unwrap(), 4096 - 384 - 3 - 256);
    config.dial.clear();
    config.expose.push(ExposeMapping {
        protocol: ProxyProtocol::Tcp,
        path,
        target: bind.to_string(),
    });
    assert!(budget(&config, 64, 0).is_err());
    assert_eq!(budget(&config, 65, 0).unwrap(), 1);
}

#[tokio::test]
async fn both_tunnel_halves_wake_the_same_bridge_after_a_speculative_read() {
    #[derive(Default)]
    struct Wakes(AtomicUsize);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    kio::clock::host_time();
    let (switch, _timers) = stream::Switch::new(None, kio::clock::now());
    let path = moq_net::Path::new("wake").unwrap();
    let acceptor = switch.accept(stream::Claim::new(path.clone())).unwrap();
    let dial = stream::Dial::new(path);
    let mut dialed = kio::wait(|w| switch.poll_dial(&dial, w)).await.unwrap();
    let (mut reply, mut request) = acceptor.accept().await.accept();
    let mut recv = dialed.answer.accepted().await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let mut tcp = listener.accept().await.unwrap().0;
    tcp.writable().await.unwrap();

    // A full request pipe parks the writer. One reply byte forces a
    // speculative read, a TCP write and then a blocking tunnel read.
    let noop = kio::Waiter::noop();
    let size = stream::Limits::default().buffer;
    assert_eq!(
        dialed.send.poll_write(&noop, &vec![0; size]),
        Poll::Ready(Ok(size))
    );
    assert_eq!(reply.poll_write(&noop, b"a"), Poll::Ready(Ok(1)));
    let wakes = Arc::new(Wakes::default());
    let waker = wakes.clone().into();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut waiter = None;
    let mut input = TcpToTunnel::new();
    input.pending = Bytes::from_static(b"q");
    let mut output = TunnelToTcp::new();
    assert!(
        input
            .poll_pump(&mut cx, &tcp, &mut dialed.send, &mut waiter, &mut None)
            .is_pending()
    );
    assert!(
        output
            .poll_pump(&mut cx, &mut tcp, &mut recv, &mut waiter, &noop)
            .is_pending()
    );
    assert_eq!(output.end, 0);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    assert_eq!(reply.poll_write(&noop, b"b"), Poll::Ready(Ok(1)));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        request.get_mut().poll_read_chunk(&noop, 1),
        Poll::Ready(Ok(Some(_)))
    ));
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
}
