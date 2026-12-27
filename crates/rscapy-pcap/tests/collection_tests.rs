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
fn explicit_prefix_does_not_weaken_full_capture_limits() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("many.pcapng");
    let output = std::fs::File::create(&file).unwrap();
    let mut writer = rscapy_pcap::ngwriter::PcapNgWriter::new(output).unwrap();
    let interface = writer.add_interface(1, 65535).unwrap();
    for i in 0..=MAX_RECORDS {
        writer
            .packet(interface, i as u64, 60, &[i as u8; 60])
            .unwrap();
    }
    writer.finish().unwrap();
    assert!(CaptureCollection::read(&file).is_err());
    assert!(CaptureCollection::read_prefix(&file, 0).is_err());
    assert!(CaptureCollection::read_prefix(&file, MAX_RECORDS + 1).is_err());
    let prefix = CaptureCollection::read_prefix(&file, 2).unwrap();
    assert_eq!(prefix.len(), 2);
    assert_eq!(prefix.get(1).unwrap().microseconds, 1);
    assert_eq!(prefix.get(1).unwrap().data, [1; 60]);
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
fn custom_export_still_rejects_mixed_roots_and_oversized_ids() {
    use rscapy_core::{linktype::CaptureLinkTypes, types::ProtocolId};
    let mut links = CaptureLinkTypes::default();
    let id = ProtocolId::new("local").unwrap();
    for invalid in [-1, 65536, 12, 101] {
        assert!(links.bind(invalid, id.clone()).is_err());
    }
    links.bind(147, id).unwrap();
    assert_eq!(links.file_id(12).unwrap(), 101);
    assert!(links.file_id(65536 + 147).is_err());
    let mut capture = collection();
    capture
        .push(CaptureRecord {
            link_type: 147,
            ..record()
        })
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed");
    assert!(capture.write_pcap_with_links(&path, &links).is_err());
    assert!(capture.write_pcapng_with_links(&path, &links).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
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
fn conversion_publishes_only_complete_files() {
    use rscapy_pcap::writer::convert_to_pcap;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcap");
    let destination = dir.path().join("result.pcap");
    collection().write_pcap(&source).unwrap();
    let bytes = std::fs::read(&source).unwrap();
    std::fs::write(&source, &bytes[..bytes.len() - 1]).unwrap();
    assert!(convert_to_pcap(&source, &destination).is_err());
    assert!(!destination.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    std::fs::write(&source, bytes).unwrap();
    assert_eq!(convert_to_pcap(&source, &destination).unwrap(), 1);
    assert_eq!(CaptureCollection::read(&destination).unwrap().len(), 1);
    assert!(convert_to_pcap(&source, &destination).is_err());
}

#[cfg(unix)]
#[test]
fn exports_are_private_and_do_not_follow_dangling_links() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcapng");
    let destination = dir.path().join("result.pcap");
    let target = dir.path().join("target");
    collection().write_pcapng(&source).unwrap();
    let mode = source.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    symlink(&target, &destination).unwrap();
    assert!(rscapy_pcap::writer::convert_to_pcap(&source, &destination).is_err());
    assert!(!target.exists());
}

#[test]
fn live_limits_rejected_before_io() {
    assert!(live::validate_limits(0, 100).is_err());

    assert!(live::validate_limits(33, 100).is_err());

    assert!(live::validate_limits(1, 2001).is_err());

    assert!(live::validate_limits(1, 100).is_ok());
}

#[test]
fn capture_validates_interface_and_filter_even_when_cancelled() {
    let cancel = AtomicBool::new(true);
    for name in [
        "",
        "any",
        ".",
        "..",
        "../lo",
        "lo\0",
        "lo 1",
        "abcdefghijklmnop",
    ] {
        assert!(live::capture(name, "", 1, 1, &cancel).is_err(), "{name:?}");
    }
    for filter in ["udp\0tcp", &"x".repeat(1025)] {
        assert!(live::capture("lo", filter, 1, 1, &cancel).is_err());
    }
    let result = live::capture("abcdefghijklmno", &"x".repeat(1024), 32, 2000, &cancel).unwrap();
    assert_eq!(result.end, CaptureEnd::Cancelled);
    assert!(result.capture.is_empty());
}

#[test]
fn capture_rejects_extreme_limits_before_cancellation() {
    let cancel = AtomicBool::new(true);
    for (count, timeout) in [(1, 0), (1, u64::MAX), (usize::MAX, 1), (0, 0)] {
        assert!(live::capture("lo", "", count, timeout, &cancel).is_err());
    }
}

#[test]
fn cancelled_capture_never_opens_interface() {
    let cancel = AtomicBool::new(true);

    let result = live::capture("lo", "", 1, 100, &cancel).unwrap();

    assert_eq!(result.end, CaptureEnd::Cancelled);

    assert!(result.capture.is_empty());
}
