use std::net::{Ipv4Addr, Ipv6Addr};

use rscapy_core::checksum::{PseudoHeader, internet_checksum};

#[test]
fn ipv4_pseudo_header_layout() {
    let header = PseudoHeader::Ipv4 {
        source: Ipv4Addr::LOCALHOST,
        destination: Ipv4Addr::LOCALHOST,
        protocol: 17,
        length: 8,
    };

    assert_eq!(
        header.to_bytes(),
        vec![127, 0, 0, 1, 127, 0, 0, 1, 0, 17, 0, 8],
    );
}

#[test]
fn ipv6_pseudo_header_layout() {
    let header = PseudoHeader::Ipv6 {
        source: Ipv6Addr::LOCALHOST,
        destination: Ipv6Addr::LOCALHOST,
        next_header: 17,
        length: 8,
    };

    assert_eq!(header.to_bytes().len(), 40);
    assert_eq!(&header.to_bytes()[32..], &[0, 0, 0, 8, 0, 0, 0, 17]);
}

#[test]
fn pseudo_header_checksum() {
    let header = PseudoHeader::Ipv4 {
        source: Ipv4Addr::LOCALHOST,
        destination: Ipv4Addr::LOCALHOST,
        protocol: 17,
        length: 3,
    };

    let data = [1, 2, 3];
    let mut expected = header.to_bytes();

    expected.extend_from_slice(&data);

    assert_eq!(
        header.checksum(&data).unwrap(),
        internet_checksum(&expected),
    );
}

#[test]
fn pseudo_header_invalid_length() {
    let header = PseudoHeader::Ipv4 {
        source: Ipv4Addr::LOCALHOST,
        destination: Ipv4Addr::LOCALHOST,
        protocol: 17,
        length: 10,
    };

    assert!(header.checksum(&[1, 2, 3]).is_err());
}
