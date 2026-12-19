use rscapy_core::checksum::*;

#[test]
fn internet_known_vector() {
    assert_eq!(internet_checksum(&[0x12, 0x34, 0x56, 0x78]), 0x9753);
}

#[test]
fn internet_empty() {
    assert_eq!(internet_checksum(&[]), 0xffff);
}

#[test]
fn internet_odd_length() {
    assert_eq!(internet_checksum(&[1]), 0xfeff);
}

#[test]
fn internet_streaming() {
    let data = b"123456789";
    let mut checksum = InternetChecksum::new();

    checksum.update(&data[..3]);
    checksum.update(&data[3..6]);
    checksum.update(&data[6..]);

    assert_eq!(checksum.finalize(), internet_checksum(data));
}

#[test]
fn internet_verify() {
    assert!(verify_internet_checksum(&[
        0x12, 0x34, 0x56, 0x78, 0x97, 0x53
    ]));
}

#[test]
fn crc16_modbus_vector() {
    assert_eq!(
        crc_checksum(b"123456789", CrcConfig::CRC16_MODBUS).unwrap(),
        0x4b37
    );
}

#[test]
fn crc16_ccitt_vector() {
    assert_eq!(
        crc_checksum(b"123456789", CrcConfig::CRC16_CCITT_FALSE).unwrap(),
        0x29b1
    );
}

#[test]
fn crc32_vector() {
    assert_eq!(
        crc_checksum(b"123456789", CrcConfig::CRC32).unwrap(),
        0xcbf43926
    );
}

#[test]
fn crc32c_vector() {
    assert_eq!(
        crc_checksum(b"123456789", CrcConfig::CRC32C).unwrap(),
        0xe3069283
    );
}

#[test]
fn adler_vector() {
    assert_eq!(adler32(b"Wikipedia"), 0x11e60398);
}

#[test]
fn fletcher_vector() {
    assert_eq!(fletcher16(b"abcde"), 0xc8f0);
}

#[test]
fn incremental_checksum() {
    let original = internet_checksum(&[0x12, 0x34, 0x56, 0x78]);

    let updated = replace_u16(original, 0x1234, 0xabcd);

    assert_eq!(updated, internet_checksum(&[0xab, 0xcd, 0x56, 0x78]));
}
