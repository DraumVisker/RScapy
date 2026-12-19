use rscapy_core::bytes::{ByteReader, ByteWriter};
use rscapy_core::error::Error;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::ByteOrder;

#[test]
fn reader_initial_position() {
    let reader = ByteReader::new(&[1, 2, 3], &ResourceLimits::default()).unwrap();

    assert_eq!(reader.position(), 0);
    assert_eq!(reader.remaining(), 3);
}

#[test]
fn reader_reads_u8() {
    let mut reader = ByteReader::new(&[0x45], &ResourceLimits::default()).unwrap();

    assert_eq!(reader.read_u8().unwrap(), 0x45);
    assert!(reader.is_eof());
}

#[test]
fn reader_reads_u16() {
    let mut reader = ByteReader::new(&[0x12, 0x34], &ResourceLimits::default()).unwrap();

    assert_eq!(reader.read_u16(ByteOrder::BigEndian).unwrap(), 0x1234);
}

#[test]
fn reader_peek_preserves_position() {
    let reader = ByteReader::new(&[1, 2, 3], &ResourceLimits::default()).unwrap();

    assert_eq!(reader.peek(2).unwrap(), &[1, 2]);
    assert_eq!(reader.position(), 0);
}

#[test]
fn failed_read_preserves_position() {
    let mut reader = ByteReader::new(&[1], &ResourceLimits::default()).unwrap();

    assert_eq!(
        reader.read_bytes(2),
        Err(Error::UnexpectedEof {
            offset: 0,
            expected: 2,
            remaining: 1,
        })
    );

    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_checkpoint_and_rollback() {
    let mut reader = ByteReader::new(&[1, 2, 3], &ResourceLimits::default()).unwrap();

    let checkpoint = reader.checkpoint();

    reader.skip(2).unwrap();
    reader.rollback(checkpoint).unwrap();

    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_rejects_invalid_seek() {
    let mut reader = ByteReader::new(&[1, 2], &ResourceLimits::default()).unwrap();

    assert!(reader.seek(3).is_err());
    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_sub_reader() {
    let mut reader = ByteReader::new(&[1, 2, 3, 4], &ResourceLimits::default()).unwrap();

    let mut sub = reader.sub_reader(2).unwrap();

    assert_eq!(sub.read_bytes(2).unwrap(), &[1, 2]);
    assert!(sub.is_eof());
    assert_eq!(reader.position(), 2);
}

#[test]
fn reader_enforces_packet_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_packet_size = 2;
    limits.max_payload_size = 2;

    assert!(ByteReader::new(&[1, 2, 3], &limits).is_err());
}

#[test]
fn writer_writes_bytes() {
    let mut writer = ByteWriter::new(&ResourceLimits::default());

    writer.write_bytes(&[1, 2, 3]).unwrap();

    assert_eq!(writer.as_slice(), &[1, 2, 3]);
}

#[test]
fn writer_writes_u16() {
    let mut writer = ByteWriter::new(&ResourceLimits::default());

    writer.write_u16(0x1234, ByteOrder::BigEndian).unwrap();

    assert_eq!(writer.as_slice(), &[0x12, 0x34]);
}

#[test]
fn writer_enforces_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_packet_size = 2;
    limits.max_payload_size = 2;

    let mut writer = ByteWriter::new(&limits);

    assert!(writer.write_bytes(&[1, 2, 3]).is_err());
    assert!(writer.is_empty());
}

#[test]
fn writer_patch() {
    let mut writer = ByteWriter::new(&ResourceLimits::default());

    writer.write_bytes(&[0, 0, 3, 4]).unwrap();
    writer.patch(0, &[1, 2]).unwrap();

    assert_eq!(writer.as_slice(), &[1, 2, 3, 4]);
}

#[test]
fn writer_rejects_invalid_patch() {
    let mut writer = ByteWriter::new(&ResourceLimits::default());

    writer.write_bytes(&[1, 2]).unwrap();

    assert!(writer.patch(1, &[3, 4]).is_err());
    assert_eq!(writer.as_slice(), &[1, 2]);
}

#[test]
fn writer_truncate() {
    let mut writer = ByteWriter::new(&ResourceLimits::default());

    writer.write_bytes(&[1, 2, 3, 4]).unwrap();
    writer.truncate(2).unwrap();

    assert_eq!(writer.as_slice(), &[1, 2]);
}

#[test]
fn writer_reader_roundtrip() {
    let limits = ResourceLimits::default();

    let mut writer = ByteWriter::new(&limits);

    writer.write_u8(0x45).unwrap();
    writer.write_u16(1234, ByteOrder::BigEndian).unwrap();
    writer.write_u32(5678, ByteOrder::LittleEndian).unwrap();
    writer.write_u64(9876, ByteOrder::BigEndian).unwrap();
    writer.write_u128(u128::MAX, ByteOrder::BigEndian).unwrap();

    let bytes = writer.into_bytes();
    let mut reader = ByteReader::new(&bytes, &limits).unwrap();

    assert_eq!(reader.read_u8().unwrap(), 0x45);
    assert_eq!(reader.read_u16(ByteOrder::BigEndian).unwrap(), 1234);
    assert_eq!(reader.read_u32(ByteOrder::LittleEndian).unwrap(), 5678);
    assert_eq!(reader.read_u64(ByteOrder::BigEndian).unwrap(), 9876);
    assert_eq!(reader.read_u128(ByteOrder::BigEndian).unwrap(), u128::MAX);
    assert!(reader.is_eof());
}
