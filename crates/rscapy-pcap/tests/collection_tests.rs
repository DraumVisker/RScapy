use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use rscapy_pcap::{
    collection::{CaptureCollection, MAX_RECORDS},
    live::{self, CaptureEnd},
    reader::CaptureRecord,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn path(extension: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    std::env::temp_dir().join(format!(
        "rscapy-{}-{}-{}.{}",
        std::process::id(),
        now,
        COUNTER.fetch_add(1, Ordering::Relaxed),
        extension,
    ))
}

fn record() -> CaptureRecord {
    CaptureRecord {
        seconds: 123,
        microseconds: 456789,
        original_length: 60,
        captured_length: 60,
        link_type: 1,
        data: vec![0; 60],
    }
}

fn collection() -> CaptureCollection {
    let mut capture = CaptureCollection::default();

    capture.push(record()).unwrap();

    capture
}

#[test]
fn collection_preserves_record_metadata() {
    let capture = collection();

    let record = capture.get(0).unwrap();

    assert_eq!(capture.len(), 1);
    assert_eq!(capture.bytes(), 60);

    assert_eq!(record.seconds, 123);
    assert_eq!(record.microseconds, 456789);

    assert_eq!(record.original_length, 60);
    assert_eq!(record.link_type, 1);
}

#[test]
fn collection_rejects_bad_record() {
    let mut capture = CaptureCollection::default();

    let mut bad = record();

    bad.captured_length = 1;

    assert!(capture.push(bad).is_err());
    assert!(capture.is_empty());
}

#[test]
fn collection_capacity_is_bounded() {
    let mut capture = CaptureCollection::default();

    for _ in 0..MAX_RECORDS {
        capture.push(record()).unwrap();
    }

    assert!(capture.push(record()).is_err());

    assert_eq!(capture.len(), MAX_RECORDS);
}

#[test]
fn replacement_preserves_timestamp() {
    let mut capture = collection();

    capture.replace_bytes(0, vec![1; 64]).unwrap();

    let result = capture.get(0).unwrap();

    assert_eq!(capture.bytes(), 64);
    assert_eq!(result.original_length, 64);
    assert_eq!(result.microseconds, 456789);
}

#[test]
fn truncated_frame_cannot_be_replaced() {
    let mut capture = CaptureCollection::default();

    let mut item = record();

    item.original_length = 100;

    capture.push(item).unwrap();

    assert!(capture.replace_bytes(0, vec![1; 64]).is_err());
}

#[test]
fn pcap_roundtrip_preserves_bytes_and_timestamp() {
    let path = path("pcap");

    let capture = collection();

    capture.write_pcap(&path).unwrap();

    let loaded = CaptureCollection::read(&path).unwrap();

    let result = loaded.get(0).unwrap();

    assert_eq!(result.data, vec![0; 60]);
    assert_eq!(result.seconds, 123);
    assert_eq!(result.microseconds, 456789);
    assert_eq!(result.original_length, 60);

    std::fs::remove_file(path).unwrap();
}

#[test]
fn pcapng_roundtrip_preserves_metadata() {
    let path = path("pcapng");

    let capture = collection();

    capture.write_pcapng(&path).unwrap();

    let loaded = CaptureCollection::read(&path).unwrap();

    let result = loaded.get(0).unwrap();

    assert_eq!(result.data, vec![0; 60]);
    assert_eq!(result.seconds, 123);
    assert_eq!(result.microseconds, 456789);

    std::fs::remove_file(path).unwrap();
}

#[test]
fn writers_never_overwrite_existing_files() {
    let path = path("existing");

    std::fs::write(&path, b"preserve").unwrap();

    let capture = collection();

    assert!(capture.write_pcap(&path).is_err());
    assert!(capture.write_pcapng(&path).is_err());

    assert_eq!(std::fs::read(&path).unwrap(), b"preserve");

    std::fs::remove_file(path).unwrap();
}

#[test]
fn live_limits_rejected_before_io() {
    assert!(live::validate_limits(0, 100).is_err());

    assert!(live::validate_limits(33, 100).is_err());

    assert!(live::validate_limits(1, 2001).is_err());

    assert!(live::validate_limits(1, 100).is_ok());
}

#[test]
fn cancelled_capture_never_opens_interface() {
    let cancel = AtomicBool::new(true);

    let result = live::capture("lo", "", 1, 100, &cancel).unwrap();

    assert_eq!(result.end, CaptureEnd::Cancelled);

    assert!(result.capture.is_empty());
}
