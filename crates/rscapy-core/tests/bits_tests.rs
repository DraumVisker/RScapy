use rscapy_core::bytes::{BitReader, BitWriter};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::BitOrder;

#[test]
fn bit_order_default() {
    assert_eq!(BitOrder::default(), BitOrder::MsbFirst);
}

#[test]
fn reader_msb_first() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0x45], BitOrder::MsbFirst, &limits).unwrap();

    assert_eq!(reader.read_bits(4).unwrap(), 4);
    assert_eq!(reader.read_bits(4).unwrap(), 5);
    assert!(reader.is_eof());
}

#[test]
fn reader_lsb_first() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0x45], BitOrder::LsbFirst, &limits).unwrap();

    assert_eq!(reader.read_bits(4).unwrap(), 5);
    assert_eq!(reader.read_bits(4).unwrap(), 4);
}

#[test]
fn reader_crosses_byte_boundary() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0xAB, 0xCD], BitOrder::MsbFirst, &limits).unwrap();

    assert_eq!(reader.read_bits(12).unwrap(), 0xABC);
    assert_eq!(reader.read_bits(4).unwrap(), 0xD);
}

#[test]
fn reader_peek_preserves_position() {
    let limits = ResourceLimits::default();

    let reader = BitReader::new(&[0xAB], BitOrder::MsbFirst, &limits).unwrap();

    assert_eq!(reader.peek_bits(4).unwrap(), 0xA);
    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_failed_read_preserves_position() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0xAB], BitOrder::MsbFirst, &limits).unwrap();

    assert!(reader.read_bits(9).is_err());
    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_checkpoint_and_rollback() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0xAB], BitOrder::MsbFirst, &limits).unwrap();

    let checkpoint = reader.checkpoint();

    reader.skip_bits(5).unwrap();
    reader.rollback(checkpoint).unwrap();

    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_byte_alignment() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0xAB, 0xCD], BitOrder::MsbFirst, &limits).unwrap();

    reader.skip_bits(3).unwrap();

    assert!(!reader.is_aligned());
    assert_eq!(reader.align_to_byte().unwrap(), 5);
    assert!(reader.is_aligned());

    assert_eq!(reader.read_bits(8).unwrap(), 0xCD);
}

#[test]
fn writer_msb_first() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    writer.write_bits(4, 4).unwrap();
    writer.write_bits(5, 4).unwrap();

    assert_eq!(writer.as_slice(), &[0x45]);
}

#[test]
fn writer_lsb_first() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::LsbFirst, &limits);

    writer.write_bits(5, 4).unwrap();
    writer.write_bits(4, 4).unwrap();

    assert_eq!(writer.as_slice(), &[0x45]);
}

#[test]
fn writer_rejects_value_overflow() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    assert!(writer.write_bits(16, 4).is_err());
    assert!(writer.is_empty());
}

#[test]
fn writer_rejects_invalid_width() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    assert!(writer.write_bits(0, 129).is_err());
    assert!(writer.is_empty());
}

#[test]
fn writer_resource_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_packet_size = 1;
    limits.max_payload_size = 1;

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    assert!(writer.write_bits(0xFFFF, 16).is_err());
    assert!(writer.is_empty());
}

#[test]
fn writer_byte_alignment() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    writer.write_bits(5, 3).unwrap();

    assert_eq!(writer.align_to_byte().unwrap(), 5);
    assert!(writer.is_aligned());
    assert_eq!(writer.as_slice(), &[0xA0]);
}

#[test]
fn bit_stream_roundtrip() {
    let limits = ResourceLimits::default();

    for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
        let mut writer = BitWriter::new(order, &limits);

        writer.write_bits(5, 3).unwrap();
        writer.write_bits(0xABC, 12).unwrap();
        writer.write_bit(true).unwrap();

        let bytes = writer.into_bytes();

        let mut reader = BitReader::new(&bytes, order, &limits).unwrap();

        assert_eq!(reader.read_bits(3).unwrap(), 5);
        assert_eq!(reader.read_bits(12).unwrap(), 0xABC);
        assert!(reader.read_bit().unwrap());
        assert!(reader.is_eof());
    }
}

#[test]
fn maximum_width_roundtrip() {
    let limits = ResourceLimits::default();

    for order in [BitOrder::MsbFirst, BitOrder::LsbFirst] {
        let mut writer = BitWriter::new(order, &limits);

        writer.write_bits(u128::MAX, 128).unwrap();

        let bytes = writer.into_bytes();

        let mut reader = BitReader::new(&bytes, order, &limits).unwrap();

        assert_eq!(reader.read_bits(128).unwrap(), u128::MAX);

        assert!(reader.is_eof());
    }
}

#[test]
fn zero_width_operations() {
    let limits = ResourceLimits::default();

    let mut writer = BitWriter::new(BitOrder::MsbFirst, &limits);

    writer.write_bits(0, 0).unwrap();

    assert!(writer.write_bits(1, 0).is_err());
    assert!(writer.is_empty());

    let mut reader = BitReader::new(&[], BitOrder::MsbFirst, &limits).unwrap();

    assert_eq!(reader.read_bits(0).unwrap(), 0);
    assert_eq!(reader.position(), 0);
}

#[test]
fn reader_rejects_invalid_seek() {
    let limits = ResourceLimits::default();

    let mut reader = BitReader::new(&[0xFF], BitOrder::MsbFirst, &limits).unwrap();

    assert!(reader.seek(9).is_err());
    assert_eq!(reader.position(), 0);
}
