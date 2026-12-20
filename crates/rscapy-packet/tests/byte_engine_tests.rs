use rscapy_packet::byte_engine::{ByteEdit, ByteEditError, MAX_PACKET_BYTES, packet_slice};

#[test]
fn insert_preserves_original() {
    let original = [1, 2, 3];

    let edited = ByteEdit::insert(1, vec![9]).apply(&original).unwrap();

    assert_eq!(edited, [1, 9, 2, 3]);
    assert_eq!(original, [1, 2, 3]);
}

#[test]
fn remove_middle_bytes() {
    let edited = ByteEdit::remove(1, 2).apply(&[1, 2, 3, 4]).unwrap();

    assert_eq!(edited, [1, 4]);
}

#[test]
fn replace_with_different_length() {
    let edited = ByteEdit::replace(1, 1, vec![7, 8])
        .apply(&[1, 2, 3])
        .unwrap();

    assert_eq!(edited, [1, 7, 8, 3]);
}

#[test]
fn append_at_end() {
    let edited = ByteEdit::insert(3, vec![4]).apply(&[1, 2, 3]).unwrap();

    assert_eq!(edited, [1, 2, 3, 4]);
}

#[test]
fn rejects_invalid_range() {
    assert_eq!(
        ByteEdit::remove(2, 8).apply(&[1, 2, 3]),
        Err(ByteEditError::InvalidRange)
    );
}

#[test]
fn rejects_overflow() {
    assert_eq!(
        ByteEdit::remove(usize::MAX, 1).apply(&[1, 2]),
        Err(ByteEditError::InvalidRange)
    );
}

#[test]
fn rejects_oversized_packet() {
    let bytes = vec![0; MAX_PACKET_BYTES];

    assert_eq!(
        ByteEdit::insert(0, vec![1]).apply(&bytes),
        Err(ByteEditError::PacketTooLarge)
    );
}

#[test]
fn rejects_empty_packet() {
    assert_eq!(
        ByteEdit::remove(0, 3).apply(&[1, 2, 3]),
        Err(ByteEditError::EmptyPacket)
    );
}

#[test]
fn slice_returns_requested_bytes() {
    assert_eq!(packet_slice(&[1, 2, 3, 4], 1, 2).unwrap(), &[2, 3]);
}

#[test]
fn slice_rejects_overflow() {
    assert_eq!(
        packet_slice(&[1, 2], usize::MAX, 1),
        Err(ByteEditError::InvalidRange)
    );
}
