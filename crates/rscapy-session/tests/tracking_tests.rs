use rscapy_session::tracking::SessionTracker;

#[test]
fn track_packets() {
    let mut tracker = SessionTracker::default();

    tracker.observe("test-flow", 100).unwrap();
    tracker.observe("test-flow", 200).unwrap();

    let stats = tracker.get("test-flow").unwrap();

    assert_eq!(stats.packets, 2);
    assert_eq!(stats.bytes, 300);
}

#[test]
fn clear_tracker() {
    let mut tracker = SessionTracker::default();

    tracker.observe("test-flow", 100).unwrap();
    tracker.clear();

    assert!(tracker.is_empty());
}
