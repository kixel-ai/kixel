//! Independent parity checks for the generated control decisions.
use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::{Mesh, Panel};

#[tokio::test]
async fn oversized_sse_lines_and_data_are_refused_by_a_live_node() {
    tokio::task::LocalSet::new()
        .run_until(async {
            const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
            let mut panel = Panel::new(Mesh::direct(), "node", false).await;
            let node = panel.start(&[]).await;
            panel.stream_started().await;

            // A single data field makes the serialized SSE line exceed the
            // raw-line bound before JSON decoding can allocate it.
            panel
                .events
                .send_replace(serde_json::Value::String("x".repeat(MAX_DOCUMENT)));
            panel.stream_started().await;

            // Several individually bounded fields still exceed the event's
            // accumulated data bound and must be refused as one document.
            let data = format!(
                "{}\n{}\n{}",
                "x".repeat(MAX_DOCUMENT / 2),
                "y".repeat(MAX_DOCUMENT / 2),
                "z"
            );
            panel.events.send_replace(serde_json::Value::String(data));
            panel.stream_started().await;
            node.stop().await;
        })
        .await;
}

#[test]
fn retry_refuses_credentials_in_both_phases() {
    for startup in [true, false] {
        assert!(!kixel_control::retry_status(startup, 401));
        assert!(!kixel_control::retry_status(startup, 403));
    }
    assert!(kixel_control::retry_status(true, 408));
    assert!(kixel_control::retry_status(true, 429));
    assert!(kixel_control::retry_status(true, 500));
    assert!(!kixel_control::retry_status(true, 600));
    assert!(!kixel_control::retry_status(true, 999));
    assert!(!kixel_control::retry_status(true, 400));
}

#[test]
fn backoff_matches_the_pinned_moq_policy() {
    assert_eq!(kixel_control::backoff_millis(0), 200);
    assert_eq!(kixel_control::backoff_millis(200), 400);
    assert_eq!(kixel_control::backoff_millis(400), 800);
    assert_eq!(kixel_control::backoff_millis(4_000), 5_000);
}

#[test]
fn revoked_and_unlisted_pins_are_refused() {
    assert!(!kixel_control::pin_allowed(false, 10, 5, false, false));
    assert!(!kixel_control::pin_allowed(true, 10, 5, true, false));
    assert!(!kixel_control::pin_allowed(true, 10, 5, false, true));
    assert!(kixel_control::pin_allowed(true, 10, 5, false, false));
    assert!(kixel_control::pin_allowed(false, 5, 5, false, false));
}

#[test]
fn capacity_guard_refuses_the_next_byte() {
    const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
    assert!(kixel_control::line_fits(MAX_DOCUMENT));
    assert!(!kixel_control::line_fits(MAX_DOCUMENT + 1));
    assert!(kixel_control::data_fits(0, MAX_DOCUMENT - 1));
    assert!(kixel_control::data_fits(0, MAX_DOCUMENT));
    assert!(kixel_control::data_fits(MAX_DOCUMENT - 1, 1));
    assert!(!kixel_control::data_fits(MAX_DOCUMENT, 1));
}

#[test]
fn sse_event_transition_preserves_the_bound_across_fields() {
    assert_eq!(kixel_control::line_kind(b"data"), 2);
    assert_eq!(kixel_control::line_kind(b"event"), 4);
    let snapshot = kixel_control::event_step(0, 1, 0);
    assert!(kixel_control::event_snapshot(snapshot));
    let data = kixel_control::event_step(snapshot, 2, 3);
    assert_eq!(data >> 1, 4);
    assert!(kixel_control::event_snapshot(data));
    let other = kixel_control::event_step(data, 4, 0);
    assert!(!kixel_control::event_snapshot(other));
    assert!(!kixel_control::event_valid(kixel_control::event_step(
        data,
        2,
        2 * 1024 * 1024,
    )));
}

#[test]
fn report_paths_reject_segments_that_can_escape_the_namespace() {
    for value in [
        b"*".as_slice(),
        b".".as_slice(),
        b"..".as_slice(),
        b"\n".as_slice(),
    ] {
        assert!(!kixel_control::valid_component(value));
    }
    assert!(kixel_control::valid_component(b"node-1"));
}

#[test]
fn control_url_and_token_boundaries_are_checked_before_transport() {
    assert!(kixel_control::valid_control_parts(
        true, true, true, true, true, true, true
    ));
    assert!(!kixel_control::valid_control_parts(
        true, true, false, true, true, true, true
    ));
    assert!(kixel_control::valid_token(b"opaque-token"));
    assert!(!kixel_control::valid_token(b"bad\nheader"));
}

proptest! {
    #[test]
    fn private_ipv4_matches_the_independent_std_oracle(prefix in any::<u16>()) {
        let [a, b] = prefix.to_be_bytes();
        let ip = Ipv4Addr::new(a, b, 0, 1);
        let shared = (0x6440..=0x647f).contains(&prefix);
        prop_assert_eq!(kixel_control::is_private_ipv4(a, b), ip.is_private() || shared);
    }

    #[test]
    fn private_ipv6_matches_the_independent_std_oracle(prefix in any::<u8>()) {
        let ip = Ipv6Addr::new(u16::from(prefix) << 8, 0, 0, 0, 0, 0, 0, 1);
        prop_assert_eq!(kixel_control::is_private_ipv6(prefix), ip.is_unique_local());
    }
}
