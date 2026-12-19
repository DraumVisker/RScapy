use rscapy_packet::standard::{
    construction,
    dependency::ResolutionPolicy,
    dependency_ip::{ExplicitIpv4Udp, resolve_ipv4_udp},
    lifecycle::PacketDocument,
    normalize::{UdpChecksum, normalize},
};

fn packet() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        &[1, 2, 3, 4],
    )
    .unwrap()
}

#[test]
fn valid_packet_roundtrip() {
    let original = packet();

    let output = resolve_ipv4_udp(
        &original,
        ExplicitIpv4Udp::default(),
        ResolutionPolicy::Automatic,
    )
    .unwrap();

    assert_eq!(output.bytes, original);
    assert_eq!(output.report.computed.len(), 4);
}

#[test]
fn damaged_checksum_repaired() {
    let original = packet();

    let mut damaged = original.clone();

    damaged[10] ^= 0xff;
    damaged[26] ^= 0xff;

    let output = resolve_ipv4_udp(
        &damaged,
        ExplicitIpv4Udp::default(),
        ResolutionPolicy::Automatic,
    )
    .unwrap();

    assert_eq!(output.bytes, original);
}

#[test]
fn payload_growth_updates_dependencies() {
    let mut bytes = packet();

    bytes.extend_from_slice(&[5, 6, 7]);

    let output = resolve_ipv4_udp(
        &bytes,
        ExplicitIpv4Udp::default(),
        ResolutionPolicy::Automatic,
    )
    .unwrap();

    assert_eq!(
        output.fields.value("ipv4.length").unwrap(),
        bytes.len() as u128,
    );

    assert_eq!(
        output.fields.value("udp.length").unwrap(),
        (bytes.len() - 20) as u128,
    );

    assert_eq!(&output.bytes[28..], &bytes[28..],);
}

#[test]
fn explicit_udp_checksum_preserved() {
    let output = resolve_ipv4_udp(
        &packet(),
        ExplicitIpv4Udp {
            udp_checksum: Some(0x1234),
            ..ExplicitIpv4Udp::default()
        },
        ResolutionPolicy::PreserveExplicit,
    )
    .unwrap();

    assert_eq!(&output.bytes[26..28], &[0x12, 0x34],);

    assert_eq!(output.report.preserved, vec!["udp.checksum"],);
}

#[test]
fn explicit_zero_checksum_preserved() {
    let output = resolve_ipv4_udp(
        &packet(),
        ExplicitIpv4Udp {
            udp_checksum: Some(0),
            ..ExplicitIpv4Udp::default()
        },
        ResolutionPolicy::PreserveExplicit,
    )
    .unwrap();

    assert_eq!(&output.bytes[26..28], &[0, 0],);
}

#[test]
fn explicit_ip_checksum_preserved() {
    let output = resolve_ipv4_udp(
        &packet(),
        ExplicitIpv4Udp {
            ip_checksum: Some(0xabcd),
            ..ExplicitIpv4Udp::default()
        },
        ResolutionPolicy::PreserveExplicit,
    )
    .unwrap();

    assert_eq!(&output.bytes[10..12], &[0xab, 0xcd],);
}

#[test]
fn malformed_length_requires_explicit_checksum() {
    assert!(
        resolve_ipv4_udp(
            &packet(),
            ExplicitIpv4Udp {
                udp_length: Some(9),
                ..ExplicitIpv4Udp::default()
            },
            ResolutionPolicy::PreserveExplicit,
        )
        .is_err()
    );
}

#[test]
fn explicit_malformed_packet_preserved() {
    let output = resolve_ipv4_udp(
        &packet(),
        ExplicitIpv4Udp {
            udp_length: Some(9),
            udp_checksum: Some(0x1234),
            ..ExplicitIpv4Udp::default()
        },
        ResolutionPolicy::PreserveExplicit,
    )
    .unwrap();

    assert_eq!(&output.bytes[24..28], &[0, 9, 0x12, 0x34],);
}

#[test]
fn automatic_overrides_manual_fields() {
    let original = packet();

    let output = resolve_ipv4_udp(
        &original,
        ExplicitIpv4Udp {
            ip_length: Some(1),
            ip_checksum: Some(1),
            udp_length: Some(1),
            udp_checksum: Some(1),
        },
        ResolutionPolicy::Automatic,
    )
    .unwrap();

    assert_eq!(output.bytes, original);
}

#[test]
fn truncated_packet_rejected() {
    assert!(
        resolve_ipv4_udp(
            &[0x45; 20],
            ExplicitIpv4Udp::default(),
            ResolutionPolicy::Automatic,
        )
        .is_err()
    );
}

#[test]
fn fragmented_packet_rejected() {
    let mut bytes = packet();

    bytes[6] |= 0x20;

    assert!(
        resolve_ipv4_udp(
            &bytes,
            ExplicitIpv4Udp::default(),
            ResolutionPolicy::Automatic,
        )
        .is_err()
    );
}

#[test]
fn independent_normalizer_agrees() {
    let mut bytes = packet();

    bytes.push(5);

    let output = resolve_ipv4_udp(
        &bytes,
        ExplicitIpv4Udp::default(),
        ResolutionPolicy::Automatic,
    )
    .unwrap();

    assert_eq!(
        output.bytes,
        normalize(&bytes, UdpChecksum::Calculate,).unwrap(),
    );
}

#[test]
fn document_dependency_undo() {
    let original = packet();

    let mut doc = PacketDocument::new(original.clone(), 65535).unwrap();

    doc.resolve_ipv4_udp_dependencies(
        ExplicitIpv4Udp {
            udp_checksum: Some(0x1234),
            ..ExplicitIpv4Udp::default()
        },
        ResolutionPolicy::PreserveExplicit,
    )
    .unwrap();

    assert!(doc.is_modified());
    assert!(doc.undo());

    assert_eq!(doc.bytes(), original);
}
