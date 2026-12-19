use std::net::Ipv4Addr;

use rscapy_core::checksum::internet_checksum;

use rscapy_packet::standard::{
    checks::{ChecksumStatus, verify_transport},
    construction, dns,
};

const SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

#[test]
fn dns_wire_format() {
    let packet = construction::dns_query("example.com", 1).unwrap();

    assert_eq!(
        construction::hex(&packet),
        "123401000001000000000000076578616d706c6503636f6d0000010001",
    );
}

#[test]
fn dns_roundtrip() {
    let packet = construction::dns_query("example.com", 28).unwrap();

    let message = dns::parse(&packet).unwrap();

    assert_eq!(message.questions[0].name, "example.com.",);

    assert_eq!(message.questions[0].qtype, 28);
}

#[test]
fn dns_invalid_label() {
    assert!(construction::dns_query("example..com", 1,).is_err());
}

#[test]
fn dns_oversized_label() {
    assert!(construction::dns_query(&"a".repeat(64), 1,).is_err());
}

#[test]
fn dns_root() {
    let packet = construction::dns_query(".", 1).unwrap();

    assert_eq!(dns::parse(&packet).unwrap().questions[0].name, ".",);
}

#[test]
fn ipv4_checksum() {
    let packet = construction::ipv4_udp(SRC, DST, 49152, 53, &[1, 2, 3]).unwrap();

    assert_eq!(internet_checksum(&packet[..20]), 0);
}

#[test]
fn udp_checksum() {
    let packet = construction::ipv4_udp(SRC, DST, 49152, 53, &[1, 2, 3]).unwrap();

    assert_eq!(
        verify_transport(false, &SRC.octets(), &DST.octets(), 17, &packet[20..],),
        ChecksumStatus::Valid,
    );
}

#[test]
fn correct_lengths() {
    let packet = construction::ipv4_udp(SRC, DST, 49152, 53, &[1, 2, 3]).unwrap();

    assert_eq!(packet.len(), 31);
    assert_eq!(&packet[2..4], &[0, 31]);
    assert_eq!(&packet[24..26], &[0, 11]);
    assert_eq!(&packet[28..], &[1, 2, 3]);
}

#[test]
fn empty_payload() {
    let packet = construction::ipv4_udp(SRC, DST, 1, 2, &[]).unwrap();

    assert_eq!(packet.len(), 28);
}

#[test]
fn oversized_payload() {
    assert!(construction::ipv4_udp(SRC, DST, 1, 2, &vec![0; 65508],).is_err());
}

#[test]
fn dns_udp_roundtrip() {
    let query = construction::dns_query("example.com", 1).unwrap();

    let packet = construction::ipv4_udp(SRC, DST, 49152, 53, &query).unwrap();

    assert_eq!(
        dns::parse(&packet[28..]).unwrap().questions[0].name,
        "example.com.",
    );
}
