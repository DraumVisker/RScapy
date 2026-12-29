use rscapy_packet::standard::{
    construction, manipulation,
    normalize::{UdpChecksum, normalize},
    unified,
};

fn udp4() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        &[1, 2, 3, 4],
    )
    .unwrap()
}

fn udp6() -> Vec<u8> {
    use rscapy_packet::standard::advanced_builder::{self, ChecksumMode, Network, UdpConfig};

    let source = "2001:db8::1".parse().unwrap();

    let destination = "2001:db8::2".parse().unwrap();

    let udp = advanced_builder::udp(
        Network::Ipv6 {
            source,
            destination,
        },
        UdpConfig {
            source_port: 49152,
            destination_port: 9000,
            checksum: ChecksumMode::Automatic,
        },
        &[1, 2, 3, 4],
    )
    .unwrap();

    advanced_builder::ipv6(source, destination, 17, 64, &udp).unwrap()
}

#[test]
fn ipv4_idempotent() {
    let p = udp4();

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), p,);
}

#[test]
fn ipv6_idempotent() {
    let p = udp6();

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), p,);
}

#[test]
fn ipv4_length_regenerated() {
    let mut p = udp4();

    p.push(5);

    let result = normalize(&p, UdpChecksum::Calculate).unwrap();

    assert_eq!(
        usize::from(u16::from_be_bytes([result[2], result[3],])),
        result.len(),
    );

    assert_eq!(
        usize::from(u16::from_be_bytes([result[24], result[25],])),
        result.len() - 20,
    );
}

#[test]
fn ipv6_length_regenerated() {
    let mut p = udp6();

    p.push(5);

    let result = normalize(&p, UdpChecksum::Calculate).unwrap();

    assert_eq!(
        usize::from(u16::from_be_bytes([result[4], result[5],])),
        result.len() - 40,
    );
}

#[test]
fn ipv4_udp_checksum_repaired() {
    let original = udp4();

    let mut p = original.clone();

    p[26] ^= 0xff;

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), original,);
}

#[test]
fn ipv6_udp_checksum_repaired() {
    let original = udp6();

    let mut p = original.clone();

    p[46] ^= 0xff;

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), original,);
}

#[test]
fn ipv4_header_checksum_repaired() {
    let original = udp4();

    let mut p = original.clone();

    p[10] ^= 0xff;

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), original,);
}

#[test]
fn absent_ipv4_checksum_preserved() {
    let mut p = udp4();

    p[26] = 0;
    p[27] = 0;

    let result = normalize(&p, UdpChecksum::PreserveAbsentIpv4).unwrap();

    assert_eq!(&result[26..28], &[0, 0],);
}

#[test]
fn ipv6_zero_checksum_replaced() {
    let original = udp6();

    let mut p = original.clone();

    p[46] = 0;
    p[47] = 0;

    assert_eq!(normalize(&p, UdpChecksum::Calculate,).unwrap(), original,);
}

#[test]
fn ipv4_fragment_rejected() {
    let mut p = udp4();

    p[6] |= 0x20;

    assert!(normalize(&p, UdpChecksum::Calculate,).is_err());
}

#[test]
fn ipv6_fragment_rejected() {
    let mut p = udp6();

    p[6] = 44;

    p.splice(40..40, [17, 0, 0, 1, 0, 0, 0, 1]);

    assert!(normalize(&p, UdpChecksum::Calculate,).is_err());
}

#[test]
fn ipv6_destination_extension_checksum() {
    let original = udp6();

    let mut p = original.clone();

    p[6] = 60;

    p.splice(40..40, [17, 0, 0, 0, 0, 0, 0, 0]);

    let result = normalize(&p, UdpChecksum::Calculate).unwrap();

    assert_eq!(&result[48..], &original[40..],);
}

#[test]
fn empty_packet_rejected() {
    assert!(normalize(&[], UdpChecksum::Calculate,).is_err());
}

#[test]
fn truncated_packet_rejected() {
    assert!(normalize(&[0x45; 10], UdpChecksum::Calculate,).is_err());
}

#[test]
fn unsupported_transport_rejected() {
    let mut p = udp4();

    p[9] = 50;

    assert!(normalize(&p, UdpChecksum::Calculate,).is_err());
}

#[test]
fn edit_ipv4_ttl() {
    let p = udp4();

    let result = manipulation::edit_unsigned_ip(&p, 0, "ttl", 32).unwrap();

    assert_eq!(result[8], 32,);

    assert_eq!(normalize(&result, UdpChecksum::Calculate,).unwrap(), result,);
}

#[test]
fn edit_ipv6_hop_limit() {
    let result = manipulation::edit_unsigned_ip(&udp6(), 0, "hop_limit", 32).unwrap();

    assert_eq!(result[7], 32,);
}

#[test]
fn edit_ipv6_keeps_trailing_capture_bytes_outside_the_datagram() {
    let mut captured = udp6();
    let mut expected = captured.clone();
    expected[7] = 32;
    let trailer = [0, 1, 0xff];
    captured.extend_from_slice(&trailer);
    let result = manipulation::edit_unsigned_ip(&captured, 0, "hop_limit", 32).unwrap();
    expected.extend_from_slice(&trailer);
    assert_eq!(result, expected);
}

#[test]
fn edit_ipv6_rejects_an_indeterminate_payload_boundary() {
    let mut bytes = udp6();
    bytes[4..6].fill(0);
    assert!(manipulation::edit_unsigned_ip(&bytes, 0, "hop_limit", 32).is_err());
}

#[test]
fn capture_trailer_counts_toward_the_packet_limit() {
    use rscapy_packet::standard::{catalog::Catalog, framework::Framework};

    // Leave room for the separate decoded-field budget, including field names.
    const LIMIT: usize = 512;
    let mut catalog = Catalog::standard().unwrap();
    catalog.limits.max_packet_size = LIMIT;
    catalog.limits.max_payload_size = LIMIT;
    Framework::new(catalog).unwrap().run(|| {
        let mut bytes = udp4();
        let end = bytes.len();
        bytes.resize(LIMIT, 0xaa);
        let edited = manipulation::edit_unsigned_ip(&bytes, 0, "ttl", 32).unwrap();
        assert_eq!(&edited[end..], &bytes[end..]);
        bytes.push(0xaa);
        let error = manipulation::edit_unsigned_ip(&bytes, 0, "ttl", 32).unwrap_err();
        assert!(error.contains("packet_size"), "{error}");
    });
}

#[test]
fn edit_field_overflow_rejected() {
    assert!(manipulation::edit_unsigned_ip(&udp4(), 0, "ttl", 256,).is_err());
}

#[test]
fn edit_unknown_field_rejected() {
    assert!(manipulation::edit_unsigned_ip(&udp4(), 0, "unknown", 1,).is_err());
}

#[test]
fn edit_udp_destination() {
    let result = manipulation::edit_unsigned_ip(&udp4(), 1, "dport", 9001).unwrap();

    assert_eq!(u16::from_be_bytes([result[22], result[23],]), 9001,);

    assert_eq!(normalize(&result, UdpChecksum::Calculate,).unwrap(), result,);
}

#[test]
fn unified_checksum_after_mutation() {
    let result = manipulation::edit_unsigned_ip(&udp4(), 0, "ttl", 32).unwrap();

    let (_, report) = unified::inspect("ipv4", &result).unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "TRANSPORT_CHECKSUM_VALID" })
    );
}
