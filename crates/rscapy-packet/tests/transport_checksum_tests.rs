use rscapy_packet::standard::checks::{ChecksumStatus, verify_transport};

use rscapy_core::checksum::internet_checksum;

const SRC: &[u8] = &[192, 0, 2, 1];
const DST: &[u8] = &[192, 0, 2, 2];

fn udp_fixture() -> Vec<u8> {
    let mut data = vec![0x12, 0x34, 0x56, 0x78, 0, 12, 0, 0, 1, 2, 3, 4];

    let mut pseudo = Vec::new();

    pseudo.extend_from_slice(SRC);
    pseudo.extend_from_slice(DST);
    pseudo.extend_from_slice(&[0, 17, 0, 12]);
    pseudo.extend_from_slice(&data);

    let checksum = internet_checksum(&pseudo);
    let checksum = if checksum == 0 { 65535 } else { checksum };

    data[6..8].copy_from_slice(&checksum.to_be_bytes());

    data
}

#[test]
fn udp_valid_checksum() {
    assert_eq!(
        verify_transport(false, SRC, DST, 17, &udp_fixture(),),
        ChecksumStatus::Valid,
    );
}

#[test]
fn udp_invalid_checksum() {
    let mut data = udp_fixture();
    data[11] ^= 1;

    assert_eq!(
        verify_transport(false, SRC, DST, 17, &data),
        ChecksumStatus::Invalid,
    );
}

#[test]
fn ipv4_udp_missing_checksum() {
    let mut data = udp_fixture();
    data[6..8].fill(0);

    assert_eq!(
        verify_transport(false, SRC, DST, 17, &data),
        ChecksumStatus::NotPresent,
    );
}

#[test]
fn ipv6_udp_missing_checksum() {
    let mut data = udp_fixture();
    data[6..8].fill(0);

    assert_eq!(
        verify_transport(true, &[0; 16], &[0; 16], 17, &data,),
        ChecksumStatus::Invalid,
    );
}

#[test]
fn truncated_transport() {
    assert_eq!(
        verify_transport(false, SRC, DST, 6, &[0; 10]),
        ChecksumStatus::Unverified,
    );
}

#[test]
fn udp_length_mismatch() {
    let mut data = udp_fixture();
    data[5] = 20;

    assert_eq!(
        verify_transport(false, SRC, DST, 17, &data),
        ChecksumStatus::Unverified,
    );
}

#[test]
fn tcp_valid_checksum() {
    let mut segment = vec![0; 20];

    segment[12] = 0x50;
    segment[13] = 2;

    let mut pseudo = Vec::new();

    pseudo.extend_from_slice(SRC);
    pseudo.extend_from_slice(DST);
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    pseudo.extend_from_slice(&segment);

    let checksum = internet_checksum(&pseudo);

    segment[16..18].copy_from_slice(&checksum.to_be_bytes());

    assert_eq!(
        verify_transport(false, SRC, DST, 6, &segment),
        ChecksumStatus::Valid,
    );
}

#[test]
fn invalid_tcp_header_length() {
    assert_eq!(
        verify_transport(false, SRC, DST, 6, &[0; 20]),
        ChecksumStatus::Unverified,
    );
}
