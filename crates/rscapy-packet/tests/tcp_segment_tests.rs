use rscapy_packet::standard::{
    advanced_builder::{self, ChecksumMode, Ipv4Config, Network, TcpConfig},
    tcp_segment::from_ip,
};

fn ipv4_tcp() -> Vec<u8> {
    let source = "192.0.2.1".parse().unwrap();

    let destination = "192.0.2.2".parse().unwrap();

    let tcp = advanced_builder::tcp(
        Network::Ipv4 {
            source,
            destination,
        },
        TcpConfig {
            source_port: 49152,
            destination_port: 9000,
            sequence: 100,
            flags: 0x18,
            ..TcpConfig::default()
        },
        &[],
        &[1, 2, 3],
    )
    .unwrap();

    advanced_builder::ipv4(
        Ipv4Config {
            source,
            destination,
            protocol: 6,
            ttl: 64,
            identification: 0,
            flags_fragment: 0,
            checksum: ChecksumMode::Automatic,
        },
        &[],
        &tcp,
    )
    .unwrap()
}

#[test]
fn parse_tcp_segment() {
    let segment = from_ip(&ipv4_tcp()).unwrap();

    assert_eq!(segment.source.port(), 49152);
    assert_eq!(segment.destination.port(), 9000);
    assert_eq!(segment.sequence, 100);
    assert_eq!(segment.payload, vec![1, 2, 3]);
}

#[test]
fn tcp_capture_padding_ignored() {
    let mut packet = ipv4_tcp();

    packet.extend_from_slice(&[0xaa; 16]);

    let segment = from_ip(&packet).unwrap();

    assert_eq!(segment.payload, vec![1, 2, 3]);
}

#[test]
fn truncated_tcp_rejected() {
    let mut packet = ipv4_tcp();

    packet.truncate(25);

    assert!(from_ip(&packet).is_err());
}

#[test]
fn fragmented_tcp_rejected() {
    let mut packet = ipv4_tcp();

    packet[6] |= 0x20;

    assert!(from_ip(&packet).is_err());
}

#[test]
fn ipv6_tcp_adapter() {
    let source = "2001:db8::1".parse().unwrap();

    let destination = "2001:db8::2".parse().unwrap();

    let tcp = advanced_builder::tcp(
        Network::Ipv6 {
            source,
            destination,
        },
        TcpConfig {
            source_port: 49152,
            destination_port: 9000,
            sequence: 500,
            flags: 0x18,
            ..TcpConfig::default()
        },
        &[],
        &[4, 5, 6],
    )
    .unwrap();

    let packet = advanced_builder::ipv6(source, destination, 6, 64, &tcp).unwrap();

    let segment = from_ip(&packet).unwrap();

    assert_eq!(segment.sequence, 500);
    assert_eq!(segment.payload, vec![4, 5, 6]);
}

#[test]
fn invalid_tcp_data_offset() {
    let mut packet = ipv4_tcp();

    packet[32] = 0xf0;

    assert!(from_ip(&packet).is_err());
}
