use std::net::{Ipv4Addr, Ipv6Addr};

use rscapy_core::checksum::internet_checksum;

use rscapy_packet::standard::{
    advanced_builder::*,
    checks::{ChecksumStatus, verify_transport},
};

const SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const DST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn network() -> Network {
    Network::Ipv4 {
        source: SRC,
        destination: DST,
    }
}

fn config() -> Ipv4Config {
    Ipv4Config {
        source: SRC,
        destination: DST,
        protocol: 6,
        ttl: 64,
        identification: 1,
        flags_fragment: 0,
        checksum: ChecksumMode::Automatic,
    }
}

#[test]
fn ethernet_wire_order() {
    let packet = ethernet([1; 6], [2; 6], 0x0800, &[3, 4]).unwrap();

    assert_eq!(&packet[..6], &[2; 6]);
    assert_eq!(&packet[6..12], &[1; 6]);
    assert_eq!(&packet[12..], &[8, 0, 3, 4]);
}

#[test]
fn vlan_wire_format() {
    let packet = vlan(5, true, 100, 0x0800, &[]).unwrap();

    assert_eq!(packet, vec![0xb0, 100, 8, 0]);
}

#[test]
fn invalid_vlan_identifier() {
    assert!(vlan(0, false, 4096, 0x0800, &[]).is_err());
}

#[test]
fn invalid_vlan_priority() {
    assert!(vlan(8, false, 100, 0x0800, &[]).is_err());
}

#[test]
fn stacked_vlan_headers() {
    let inner = vlan(0, false, 100, 0x0800, &[]).unwrap();

    let outer = vlan(0, false, 200, 0x8100, &inner).unwrap();

    assert_eq!(outer, vec![0, 200, 0x81, 0, 0, 100, 8, 0],);
}

#[test]
fn tcp_automatic_checksum() {
    let packet = tcp(network(), TcpConfig::default(), &[], &[1, 2, 3]).unwrap();

    assert_eq!(
        verify_transport(false, &SRC.octets(), &DST.octets(), 6, &packet,),
        ChecksumStatus::Valid,
    );
}

#[test]
fn tcp_manual_checksum() {
    let packet = tcp(
        network(),
        TcpConfig {
            checksum: ChecksumMode::Explicit(0x1234),
            ..TcpConfig::default()
        },
        &[],
        &[],
    )
    .unwrap();

    assert_eq!(&packet[16..18], &[0x12, 0x34]);
}

#[test]
fn tcp_options() {
    let options = [2, 4, 5, 180];

    let packet = tcp(network(), TcpConfig::default(), &options, &[]).unwrap();

    assert_eq!(packet[12] >> 4, 6);
    assert_eq!(&packet[20..], &options);
}

#[test]
fn tcp_invalid_options() {
    assert!(tcp(network(), TcpConfig::default(), &[1, 2, 3], &[],).is_err());
}

#[test]
fn ipv4_header_checksum() {
    let packet = ipv4(config(), &[], &[1, 2, 3]).unwrap();

    assert_eq!(internet_checksum(&packet[..20]), 0);
    assert_eq!(packet.len(), 23);
}

#[test]
fn ipv4_options() {
    let packet = ipv4(config(), &[1, 1, 0, 0], &[]).unwrap();

    assert_eq!(packet[0] & 15, 6);
    assert_eq!(internet_checksum(&packet), 0);
}

#[test]
fn ipv4_manual_checksum() {
    let packet = ipv4(
        Ipv4Config {
            checksum: ChecksumMode::Explicit(0x4321),
            ..config()
        },
        &[],
        &[],
    )
    .unwrap();

    assert_eq!(&packet[10..12], &[0x43, 0x21]);
}

#[test]
fn ipv6_udp_checksum() {
    let source = Ipv6Addr::LOCALHOST;
    let destination = Ipv6Addr::UNSPECIFIED;

    let packet = udp(
        Network::Ipv6 {
            source,
            destination,
        },
        UdpConfig {
            source_port: 49152,
            destination_port: 53,
            checksum: ChecksumMode::Automatic,
        },
        &[1, 2, 3],
    )
    .unwrap();

    assert_eq!(
        verify_transport(true, &source.octets(), &destination.octets(), 17, &packet,),
        ChecksumStatus::Valid,
    );
}

#[test]
fn ipv6_header() {
    let packet = ipv6(
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::UNSPECIFIED,
        17,
        64,
        &[1, 2, 3],
    )
    .unwrap();

    assert_eq!(packet.len(), 43);
    assert_eq!(packet[0], 0x60);
    assert_eq!(&packet[4..6], &[0, 3]);
    assert_eq!(&packet[40..], &[1, 2, 3]);
}

#[test]
fn udp_manual_checksum() {
    let packet = udp(
        network(),
        UdpConfig {
            source_port: 1,
            destination_port: 2,
            checksum: ChecksumMode::Explicit(0),
        },
        &[],
    )
    .unwrap();

    assert_eq!(&packet[6..8], &[0, 0]);
}
