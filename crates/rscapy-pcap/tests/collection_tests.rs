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
fn copying_records_retains_sparse_interfaces() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.pcapng");
    let encode = |ids: &[u32]| {
        let mut writer = rscapy_pcap::ngwriter::PcapNgWriter::new(Vec::new()).unwrap();
        for _ in 0..3 {
            writer.add_interface(1, 65535).unwrap();
        }
        for &id in ids {
            writer.packet(id, 123_456_789, 60, &[0; 60]).unwrap();
        }
        writer.finish().unwrap()
    };
    std::fs::write(&path, encode(&[2, 1])).unwrap();
    let input = CaptureCollection::read(&path).unwrap();
    let mut output = CaptureCollection::default();
    assert!(output.push_from(&input, 2).is_err());
    assert!(output.is_empty());
    output.push(record()).unwrap();
    output.push_from(&input, 1).unwrap();
    output.push_from(&collection(), 0).unwrap();
    output.push_from(&input, 0).unwrap();
    output.push(record()).unwrap();
    let mut bytes = Vec::new();
    output
        .write_pcapng_to(&mut bytes, &Default::default())
        .unwrap();
    assert_eq!(bytes, encode(&[0, 1, 0, 2, 0]));
    for _ in output.len()..MAX_RECORDS {
        output.push_from(&input, 1).unwrap();
    }
    assert!(output.push_from(&input, 0).is_err());
    assert_eq!(output.len(), MAX_RECORDS);
    assert_eq!(output.bytes(), MAX_RECORDS * 60);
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

// Check the serialized IDs independently of libpcap, which hides them.
fn exported_ids(path: &std::path::Path) -> Vec<u32> {
    let bytes = std::fs::read(path).unwrap();
    let mut blocks = bytes.as_slice();
    let mut ids = Vec::new();
    let mut interfaces = 0;
    while !blocks.is_empty() {
        let word = |pos| u32::from_le_bytes(blocks[pos..pos + 4].try_into().unwrap());
        let size = word(4) as usize;
        assert!(size >= 12 && size <= blocks.len());
        assert_eq!(word(size - 4), size as u32);
        match word(0) {
            1 => interfaces += 1,
            6 => {
                assert!(word(8) < interfaces);
                ids.push(word(8));
            }
            _ => {}
        }
        blocks = &blocks[size..];
    }
    ids
}

#[test]
fn pcapng_preserves_interface_ids_on_prefix_edit_and_reexport() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input");
    let mut writer = rscapy_pcap::ngwriter::PcapNgWriter::new(Vec::new()).unwrap();
    for _ in 0..2 {
        writer.add_interface(1, 65535).unwrap();
    }
    for id in [1, 0, 1] {
        writer.packet(id, 123, 60, &[42; 60]).unwrap();
    }
    std::fs::write(&source, writer.finish().unwrap()).unwrap();
    let mut capture = CaptureCollection::read(&source).unwrap();
    capture.replace_bytes(1, vec![7; 64]).unwrap();
    capture.push(record()).unwrap();
    let copy = dir.path().join("copy");
    capture.clone().write_pcapng(&copy).unwrap();
    assert_eq!(exported_ids(&copy), [1, 0, 1, 0]);
    let mut buffer = Vec::new();
    capture
        .write_pcapng_to(&mut buffer, &Default::default())
        .unwrap();
    assert_eq!(buffer, std::fs::read(&copy).unwrap());
    assert!(
        capture
            .write_pcapng_to(&mut [0u8; 20][..], &Default::default())
            .is_err()
    );
    let mut untouched = Vec::new();
    assert!(
        CaptureCollection::default()
            .write_pcapng_to(&mut untouched, &Default::default())
            .is_err()
    );
    assert!(untouched.is_empty());
    let loaded = CaptureCollection::read(&copy).unwrap();
    assert_eq!(loaded.get(1).unwrap().data, [7; 64]);
    assert_eq!(loaded.get(2).unwrap().microseconds, 123);

    let prefix = CaptureCollection::read_prefix(&source, 1).unwrap();
    let out = dir.path().join("prefix");
    prefix.write_pcapng(&out).unwrap();
    assert_eq!(exported_ids(&out), [1]);
    let classic = dir.path().join("classic");
    assert!(
        capture
            .write_pcap(&classic)
            .unwrap_err()
            .contains("interface")
    );
    assert!(!classic.exists());
}

#[test]
fn pcapng_distinguishes_section_local_ids_and_checks_the_export_limit() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input");
    let mut section = rscapy_pcap::ngwriter::PcapNgWriter::new(Vec::new()).unwrap();
    section.add_interface(1, 65535).unwrap();
    section.packet(0, 0, 60, &[0; 60]).unwrap();
    let section = section.finish().unwrap();
    std::fs::write(&source, section.repeat(2)).unwrap();
    let copy = dir.path().join("copy");
    CaptureCollection::read(&source)
        .unwrap()
        .write_pcapng(&copy)
        .unwrap();
    assert_eq!(exported_ids(&copy), [0, 1]);

    let mut many = rscapy_pcap::ngwriter::PcapNgWriter::new(Vec::new()).unwrap();
    for _ in 0..256 {
        many.add_interface(1, 65535).unwrap();
    }
    let mut bytes = many.finish().unwrap();
    bytes.extend_from_slice(&section);
    std::fs::write(&source, bytes).unwrap();
    let capture = CaptureCollection::read(&source).unwrap();
    let out = dir.path().join("unrepresentable");
    assert!(
        capture
            .write_pcapng(&out)
            .unwrap_err()
            .contains("interface")
    );
    assert!(!out.exists());
}

#[test]
fn pcapng_big_endian_packet_kinds_and_malformed_tail() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("packets");
    let mut bytes = Vec::new();
    let mut block = |kind: u32, body: &[u32]| {
        let size = 12 + body.len() as u32 * 4;
        bytes.extend(kind.to_be_bytes());
        bytes.extend(size.to_be_bytes());
        bytes.extend(body.iter().flat_map(|word| word.to_be_bytes()));
        bytes.extend(size.to_be_bytes());
    };
    block(0x0a0d0d0a, &[0x1a2b3c4d, 0x00010000, u32::MAX, u32::MAX]);
    block(1, &[0x00010000, 65535]);
    block(1, &[0x00010000, 65535]);
    block(0x8000000a, &[]); // Unknown block with no body.
    block(6, &[1, 0, 1, 4, 4, 0x01020304]);
    block(3, &[4, 0x05060708]);
    block(2, &[0x0001ffff, 0, 2, 4, 4, 0x090a0b0c]);
    std::fs::write(&source, &bytes).unwrap();
    let copy = dir.path().join("copy");
    let capture = CaptureCollection::read(&source).unwrap();
    capture.write_pcapng(&copy).unwrap();
    assert_eq!(exported_ids(&copy), [1, 0, 1]);
    assert_eq!(capture.get(2).unwrap().data, [9, 10, 11, 12]);

    bytes.pop();
    std::fs::write(&source, bytes).unwrap();
    assert!(CaptureCollection::read(&source).is_err());
    assert_eq!(CaptureCollection::read_prefix(&source, 2).unwrap().len(), 2);
}

#[test]
fn conversion_keeps_submicrosecond_intervals_in_both_byte_orders() {
    use rscapy_pcap::writer::convert_to_pcap;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input");
    for little in [true, false] {
        let word = if little {
            u32::to_le_bytes
        } else {
            u32::to_be_bytes
        };
        let mut bytes = word(0xa1b23c4d).to_vec();
        bytes.extend(word(if little { 0x00040002 } else { 0x00020004 }));
        bytes.extend([0; 8]);
        bytes.extend(word(65535));
        bytes.extend(word(1));
        for nanos in [123_456_100, 123_456_900] {
            for value in [1_700_000_000, nanos, 4, 60] {
                bytes.extend(word(value));
            }
            bytes.extend([1, 2, 3, 4]);
        }
        std::fs::write(&source, &bytes).unwrap();
        let destination = dir.path().join(format!("converted-{little}"));
        assert_eq!(convert_to_pcap(&source, &destination).unwrap(), 2);
        let out = std::fs::read(&destination).unwrap();
        let native = |at| u32::from_ne_bytes(out[at..at + 4].try_into().unwrap());
        assert_eq!(native(0), 0xa1b23c4d);
        assert_eq!(native(24), 1_700_000_000);
        assert_eq!((native(28), native(48)), (123_456_100, 123_456_900));
        assert_eq!((native(32), native(36)), (4, 60));
        assert_eq!(&out[60..], &[1, 2, 3, 4]);
        // A bad fraction in the second record must not publish the first.
        bytes[48..52].copy_from_slice(&word(1_000_000_000));
        std::fs::write(&source, bytes).unwrap();
        let bad = dir.path().join("bad");
        assert!(convert_to_pcap(&source, &bad).is_err());
        assert!(!bad.exists());
    }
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
    let converted = CaptureCollection::read(&destination).unwrap();
    assert_eq!(converted.len(), 1);
    assert_eq!(
        converted.get(0).unwrap().microseconds,
        record().microseconds
    );
    let before = std::fs::read(&destination).unwrap();
    assert!(convert_to_pcap(&source, &destination).is_err());
    assert_eq!(std::fs::read(&destination).unwrap(), before);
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
