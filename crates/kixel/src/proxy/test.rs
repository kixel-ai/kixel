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
