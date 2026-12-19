use std::net::{Ipv4Addr, Ipv6Addr};

use rscapy_packet::standard::{
    advanced_builder as builder, application, construction,
    dhcp_protocol::{Kind, parse},
    unified,
};

use rscapy_fields::value::FieldValue;

fn bootp() -> Vec<u8> {
    let mut data = vec![0; 236];

    data[0] = 1;
    data[1] = 1;
    data[2] = 6;

    data[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);

    data
}

fn dhcp() -> Vec<u8> {
    let mut data = bootp();

    data.extend_from_slice(&[99, 130, 83, 99, 53, 1, 1, 255]);

    data
}

fn udp4(source: u16, destination: u16, data: &[u8]) -> Vec<u8> {
    construction::ipv4_udp(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        source,
        destination,
        data,
    )
    .unwrap()
}

#[test]
fn bootp_header() {
    let fields = parse(Kind::Bootp, &bootp()).unwrap();

    assert_eq!(fields.get("xid"), Some(&FieldValue::Unsigned(0x12345678)),);
}

#[test]
fn bootp_truncation() {
    assert!(parse(Kind::Bootp, &bootp()[..235],).is_err());
}

#[test]
fn dhcp_discover() {
    let fields = parse(Kind::Dhcp, &dhcp()).unwrap();

    assert_eq!(fields.get("message_type"), Some(&FieldValue::Unsigned(1)),);
}

#[test]
fn dhcp_missing_end() {
    let mut data = dhcp();

    data.truncate(data.len() - 1);

    assert!(parse(Kind::Dhcp, &data).is_err());
}

#[test]
fn dhcp_missing_cookie() {
    assert!(parse(Kind::Dhcp, &bootp(),).is_err());
}

#[test]
fn dhcp_truncated_option() {
    let mut data = bootp();

    data.extend_from_slice(&[99, 130, 83, 99, 53, 5, 1]);

    assert!(parse(Kind::Dhcp, &data).is_err());
}

#[test]
fn dhcp_not_bootp() {
    assert!(parse(Kind::Bootp, &dhcp()).is_err());
}

#[test]
fn dhcpv6_solicit() {
    let fields = parse(Kind::Dhcpv6, &[1, 0x12, 0x34, 0x56, 0, 8, 0, 2, 0, 0]).unwrap();

    assert_eq!(fields.get("xid"), Some(&FieldValue::Unsigned(0x123456)),);
}

#[test]
fn dhcpv6_truncated_option() {
    assert!(parse(Kind::Dhcpv6, &[1, 0, 0, 1, 0, 8, 0, 2, 0],).is_err());
}

#[test]
fn dhcpv6_relay_unsupported() {
    assert!(parse(Kind::Dhcpv6, &[12, 0, 0, 0],).is_err());
}

#[test]
fn bootp_binding() {
    assert_eq!(
        application::select(&udp4(68, 67, &bootp())[20..]),
        Some("bootp"),
    );
}

#[test]
fn dhcp_binding() {
    assert_eq!(
        application::select(&udp4(68, 67, &dhcp())[20..]),
        Some("dhcp"),
    );
}

#[test]
fn unrelated_ports() {
    assert_eq!(application::select(&udp4(1234, 5678, &dhcp())[20..]), None,);
}

#[test]
fn malformed_dhcp_not_promoted() {
    let mut data = dhcp();

    data.truncate(data.len() - 1);

    assert_eq!(application::select(&udp4(68, 67, &data)[20..]), None,);
}

#[test]
fn dhcp_real_layer() {
    let packet = unified::decode("ipv4", &udp4(68, 67, &dhcp())).unwrap();

    assert_eq!(packet.layers[2].protocol.as_str(), "dhcp",);

    assert_eq!(packet.layers[2].offset, 28,);

    assert!(packet.payload.is_empty());
}

#[test]
fn dhcpv6_real_layer() {
    let source: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();

    let udp = builder::udp(
        builder::Network::Ipv6 {
            source,
            destination,
        },
        builder::UdpConfig {
            source_port: 546,
            destination_port: 547,
            checksum: builder::ChecksumMode::Automatic,
        },
        &[1, 0, 0, 1],
    )
    .unwrap();

    let ip = builder::ipv6(source, destination, 17, 64, &udp).unwrap();

    let packet = unified::decode("ipv6", &ip).unwrap();

    assert_eq!(packet.layers[2].protocol.as_str(), "dhcpv6",);

    assert!(packet.payload.is_empty());
}
