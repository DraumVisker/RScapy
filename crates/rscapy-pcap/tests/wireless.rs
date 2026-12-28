use rscapy_pcap::{
    live::{CaptureEnd, capture_configured},
    wireless::{require_monitor, validate_link},
};
use std::sync::atomic::AtomicBool;

#[test]
fn wireless_dlt_allowlist() {
    for link in [105, 127] {
        assert!(validate_link(link).is_ok());
    }
    for link in [-1, 0, 1, 113, 119, 192, 276, i32::MAX] {
        assert!(validate_link(link).is_err());
    }
}

#[test]
fn invalid_names_rejected_before_lookup() {
    for name in [
        "",
        ".",
        "..",
        "any",
        "../test",
        "--help",
        "a b",
        "a\0b",
        "0123456789abcdef",
    ] {
        assert_eq!(
            require_monitor(name).unwrap_err(),
            "Invalid wireless interface"
        );
    }
}

#[test]
fn validate_before_cancellation_and_cancel_before_device_access() {
    let cancelled = AtomicBool::new(true);
    for monitor in [true, false] {
        let capture =
            |snaplen| capture_configured("fixture0", "", 1, 1, &cancelled, snaplen, monitor);
        for n in [-1, 0, 65536] {
            assert!(capture(n).is_err());
        }
        for n in [1, 65535] {
            assert_eq!(capture(n).unwrap().end, CaptureEnd::Cancelled);
        }
    }
}
