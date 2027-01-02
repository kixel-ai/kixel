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
