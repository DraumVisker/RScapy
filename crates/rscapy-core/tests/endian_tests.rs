use rscapy_core::endian::*;
use rscapy_core::types::ByteOrder;

#[test]
fn decode_big_endian() {
    assert_eq!(decode_u16([0x12, 0x34], ByteOrder::BigEndian), 0x1234);
}

#[test]
fn decode_little_endian() {
    assert_eq!(decode_u16([0x12, 0x34], ByteOrder::LittleEndian), 0x3412);
}

#[test]
fn encode_big_endian() {
    assert_eq!(encode_u16(0x1234, ByteOrder::BigEndian), [0x12, 0x34]);
}

#[test]
fn encode_little_endian() {
    assert_eq!(encode_u16(0x1234, ByteOrder::LittleEndian), [0x34, 0x12]);
}

#[test]
fn u32_roundtrip() {
    for order in [ByteOrder::BigEndian, ByteOrder::LittleEndian] {
        assert_eq!(decode_u32(encode_u32(0x12345678, order), order), 0x12345678);
    }
}

#[test]
fn u64_roundtrip() {
    for order in [ByteOrder::BigEndian, ByteOrder::LittleEndian] {
        assert_eq!(decode_u64(encode_u64(u64::MAX, order), order), u64::MAX);
    }
}

#[test]
fn u128_roundtrip() {
    for order in [ByteOrder::BigEndian, ByteOrder::LittleEndian] {
        let value = 0x1234567890ABCDEF1234567890ABCDEFu128;

        assert_eq!(decode_u128(encode_u128(value, order), order), value);
    }
}
