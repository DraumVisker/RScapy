use rscapy_packet::standard::{
    construction,
    lifecycle::{PacketDocument, compare},
    normalize::{UdpChecksum, normalize},
    stream::{InsertStatus, StreamBuffer},
    unified,
};

fn document() -> PacketDocument {
    PacketDocument::new(vec![0, 1, 2, 3], 65535).unwrap()
}

fn packet() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        &[1, 2, 3, 4],
    )
    .unwrap()
}

#[test]
fn captured_snapshot_keeps_source_but_not_edit_history() {
    let mut doc = PacketDocument::from_capture(vec![1, 2], 4, 17, 125000, 99, 1).unwrap();
    doc.insert(2, &[3]).unwrap();
    let mut snapshot = doc.snapshot_with_bytes(doc.bytes().to_vec()).unwrap();
    assert_eq!(snapshot.metadata().time_micros, 17_125_000);
    assert_eq!(snapshot.metadata().wirelen, Some(99));
    assert_eq!(snapshot.metadata().link_type, Some(1));
    assert_eq!(snapshot.original(), &[1, 2]);
    assert!(!snapshot.undo());
    assert!(snapshot.is_modified());
    snapshot.reset().unwrap();
    assert_eq!(snapshot.bytes(), &[1, 2]);
    assert_eq!(doc.bytes(), &[1, 2, 3]);
    assert!(doc.snapshot_with_bytes(vec![0; 5]).is_err());
}

#[test]
fn invalid_capture_metadata_is_rejected() {
    for (seconds, micros, wirelen) in [(0, -1, 2), (0, 1_000_000, 2), (i64::MAX, 0, 2), (0, 0, 1)] {
        assert!(PacketDocument::from_capture(vec![1, 2], 4, seconds, micros, wirelen, 1).is_err());
    }
}

#[test]
fn clone_is_independent() {
    let original = document();

    let mut cloned = original.duplicate();

    cloned.replace(1, 2, &[0xaa, 0xbb]).unwrap();

    assert_eq!(original.bytes(), &[0, 1, 2, 3],);

    assert_eq!(cloned.bytes(), &[0, 0xaa, 0xbb, 3],);
}

#[test]
fn original_remains_unchanged() {
    let mut doc = document();

    doc.remove(1, 2).unwrap();

    assert_eq!(doc.original(), &[0, 1, 2, 3],);
}

#[test]
fn undo_restores_bytes() {
    let mut doc = document();

    doc.insert(1, &[0xff]).unwrap();

    assert!(doc.undo());

    assert_eq!(doc.bytes(), &[0, 1, 2, 3],);
}

#[test]
fn redo_restores_edit() {
    let mut doc = document();

    doc.insert(1, &[0xff]).unwrap();

    assert!(doc.undo());

    assert!(doc.redo());

    assert_eq!(doc.bytes(), &[0, 0xff, 1, 2, 3],);
}

#[test]
fn new_edit_clears_redo() {
    let mut doc = document();

    doc.insert(1, &[0xff]).unwrap();

    assert!(doc.undo());

    doc.insert(1, &[0xaa]).unwrap();

    assert!(!doc.redo());
}

#[test]
fn failed_edit_is_atomic() {
    let mut doc = document();

    assert!(doc.remove(20, 2,).is_err());

    assert_eq!(doc.bytes(), &[0, 1, 2, 3],);

    assert!(!doc.undo());
}

#[test]
fn reset_restores_original() {
    let mut doc = document();

    doc.remove(1, 2).unwrap();

    doc.reset().unwrap();

    assert!(!doc.is_modified());
}

#[test]
fn history_is_bounded() {
    let mut doc = document();

    for value in 10..30 {
        doc.replace(0, 1, &[value]).unwrap();
    }

    let mut count = 0;

    while doc.undo() {
        count += 1;
    }

    assert_eq!(count, 16);
}

#[test]
fn no_op_does_not_create_history() {
    let mut doc = document();

    doc.replace(1, 1, &[1]).unwrap();

    assert!(!doc.undo());
}

#[test]
fn compare_identical() {
    let diff = compare(&[1, 2, 3], &[1, 2, 3], 10);

    assert_eq!(diff.changed_positions, 0,);
}

#[test]
fn compare_changed_position() {
    let diff = compare(&[1, 2, 3], &[1, 4, 3], 10);

    assert_eq!(diff.changed_positions, 1,);

    assert_eq!(diff.differences[0].offset, 1,);

    assert_eq!(diff.differences[0].before, Some(2),);

    assert_eq!(diff.differences[0].after, Some(4),);
}

#[test]
fn compare_shorter_packet() {
    let diff = compare(&[1, 2, 3], &[1], 10);

    assert_eq!(diff.changed_positions, 2,);

    assert_eq!(diff.differences[0].after, None,);
}

#[test]
fn compare_limit() {
    let diff = compare(&[0; 20], &[1; 20], 4);

    assert_eq!(diff.differences.len(), 4,);

    assert_eq!(diff.omitted, 16,);
}

#[test]
fn raw_layer_removal() {
    let bytes = packet();

    let mut doc = PacketDocument::new(bytes.clone(), 65535).unwrap();

    doc.remove_layer_raw("ipv4", 1).unwrap();

    let mut expected = bytes[..20].to_vec();

    expected.extend_from_slice(&bytes[28..]);

    assert_eq!(doc.bytes(), expected,);
}

#[test]
fn raw_layer_insertion() {
    let bytes = packet();

    let mut doc = PacketDocument::new(bytes.clone(), 65535).unwrap();

    doc.insert_before_layer_raw("ipv4", 1, &[0xaa, 0xbb])
        .unwrap();

    assert_eq!(&doc.bytes()[..20], &bytes[..20],);

    assert_eq!(&doc.bytes()[20..22], &[0xaa, 0xbb],);

    assert_eq!(&doc.bytes()[22..], &bytes[20..],);
}

#[test]
fn structured_edit_and_undo() {
    let bytes = packet();

    let mut doc = PacketDocument::new(bytes.clone(), 65535).unwrap();

    doc.set_unsigned_ip(0, "ttl", 32).unwrap();

    assert_eq!(doc.bytes()[8], 32,);

    assert!(doc.undo());

    assert_eq!(doc.bytes(), bytes,);
}

#[test]
fn structured_edit_preserves_capture_suffix_and_history() {
    let mut original = packet();
    let end = original.len();
    original.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let mut doc = PacketDocument::new(original.clone(), original.len()).unwrap();
    doc.set_unsigned_ip(1, "dport", 9001).unwrap();
    let edited = doc.bytes().to_vec();
    assert_eq!(&edited[end..], &original[end..]);
    assert_eq!(&edited[22..24], &9001u16.to_be_bytes());
    assert_eq!(&edited[2..4], &original[2..4]);
    assert_eq!(&edited[24..26], &original[24..26]);
    assert_eq!(
        normalize(&edited[..end], UdpChecksum::Calculate).unwrap(),
        &edited[..end]
    );
    assert_eq!(doc.original(), original);
    assert!(doc.undo());
    assert_eq!(doc.bytes(), original);
    assert!(doc.redo());
    assert_eq!(doc.bytes(), edited);
}

#[test]
fn structured_edit_rejects_truncated_datagrams_without_committing() {
    let mut ipv4 = packet();
    ipv4.pop();
    let mut ipv6 = vec![0; 40];
    ipv6[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 1, 59, 64]);
    for (bytes, field) in [(ipv4, "ttl"), (ipv6, "hop_limit")] {
        let mut doc = PacketDocument::new(bytes.clone(), 65535).unwrap();
        assert!(doc.set_unsigned_ip(0, field, 63).is_err());
        assert_eq!(doc.bytes(), bytes);
        assert!(!doc.undo());
    }
}

#[test]
fn normalization_and_undo() {
    let mut bytes = packet();

    bytes[10] ^= 0xff;

    let mut doc = PacketDocument::new(bytes.clone(), 65535).unwrap();

    doc.normalize_ip().unwrap();

    assert_eq!(doc.bytes(), packet(),);

    assert!(doc.undo());

    assert_eq!(doc.bytes(), bytes,);
}

#[test]
fn stream_in_order() {
    let mut stream = StreamBuffer::new(100, 128, 256).unwrap();

    stream.insert(100, &[1, 2, 3]).unwrap();

    assert_eq!(stream.drain_contiguous(128), vec![1, 2, 3],);
}

#[test]
fn stream_out_of_order() {
    let mut stream = StreamBuffer::new(0, 128, 256).unwrap();

    stream.insert(3, &[4, 5]).unwrap();

    assert!(stream.drain_contiguous(128).is_empty());

    stream.insert(0, &[1, 2, 3]).unwrap();

    assert_eq!(stream.drain_contiguous(128), vec![1, 2, 3, 4, 5],);
}

#[test]
fn stream_duplicate() {
    let mut stream = StreamBuffer::new(0, 128, 256).unwrap();

    stream.insert(0, &[1, 2, 3]).unwrap();

    assert_eq!(
        stream.insert(0, &[1, 2, 3],).unwrap(),
        InsertStatus::Duplicate,
    );

    assert_eq!(stream.buffered(), 3,);
}

#[test]
fn stream_identical_overlap() {
    let mut stream = StreamBuffer::new(0, 128, 256).unwrap();

    stream.insert(0, &[1, 2, 3]).unwrap();

    stream.insert(2, &[3, 4, 5]).unwrap();

    assert_eq!(stream.drain_contiguous(128), vec![1, 2, 3, 4, 5],);
}

#[test]
fn stream_conflicting_overlap() {
    let mut stream = StreamBuffer::new(0, 128, 256).unwrap();

    stream.insert(0, &[1, 2, 3]).unwrap();

    assert!(stream.insert(2, &[9, 4, 5],).is_err());

    assert_eq!(stream.buffered(), 3,);

    assert_eq!(stream.drain_contiguous(128), vec![1, 2, 3],);
}

#[test]
fn stream_resource_limit() {
    let mut stream = StreamBuffer::new(0, 4, 64).unwrap();

    stream.insert(0, &[1, 2, 3]).unwrap();

    assert!(stream.insert(3, &[4, 5],).is_err());

    assert_eq!(stream.buffered(), 3,);
}

#[test]
fn stream_window_limit() {
    let mut stream = StreamBuffer::new(0, 128, 32).unwrap();

    assert!(stream.insert(100, &[1],).is_err());
}

#[test]
fn stream_consumed_range() {
    let mut stream = StreamBuffer::new(0, 128, 256).unwrap();

    stream.insert(0, &[1, 2, 3]).unwrap();

    assert_eq!(stream.drain_contiguous(2), vec![1, 2],);

    assert!(stream.insert(0, &[1],).is_err());
}

#[test]
fn stream_offset_overflow() {
    let mut stream = StreamBuffer::new(u64::MAX - 2, 128, 256).unwrap();

    assert!(stream.insert(u64::MAX - 1, &[1, 2, 3],).is_err());
}

#[test]
fn truncated_packets_do_not_panic() {
    let bytes = packet();

    for length in 0..bytes.len() {
        let _ = unified::decode("ipv4", &bytes[..length]);

        let _ = normalize(&bytes[..length], UdpChecksum::Calculate);
    }
}

#[test]
fn deterministic_parser_hardening() {
    let mut state = 0x12345678u32;

    for length in 0..256 {
        let mut bytes = Vec::new();

        for _ in 0..length {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;

            bytes.push(state as u8);
        }

        for protocol in [
            "ethernet", "ipv4", "ipv6", "tcp", "udp", "dns", "dhcp", "dhcpv6",
        ] {
            let _ = unified::decode(protocol, &bytes);
        }
    }
}
