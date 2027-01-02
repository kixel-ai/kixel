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
    fn mapping_permits_match_owned_semaphore(ops in proptest::collection::vec(0..4u8, 0..512)) {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(PROXY_MAX_CONNECTIONS));
        let mut held = Vec::new();
        let permits = Pool::new();
        for op in ops.into_iter().chain(std::iter::repeat_n(1, PROXY_MAX_CONNECTIONS + 1)) {
            if op == 0 {
                held.pop();
            } else {
                let acquired = semaphore.clone().try_acquire_owned();
                let guard = permits.acquire();
                proptest::prop_assert_eq!(guard.is_some(), acquired.is_ok());
                if let Ok(permit) = acquired {
                    held.push((permit, guard.unwrap()));
                }
            }
        }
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
