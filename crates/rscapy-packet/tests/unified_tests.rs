use std::net::Ipv4Addr;

use rscapy_core::{
    limits::ResourceLimits,
    types::{DecodeMode, ProtocolId},
};

use rscapy_registry::protocol::Protocol;

use rscapy_packet::standard::{application, construction, dns_protocol::DnsProtocol, unified};

fn query() -> Vec<u8> {
    construction::dns_query("example.com", 1).unwrap()
}

fn packet() -> Vec<u8> {
    construction::ipv4_udp(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        49152,
        53,
        &query(),
    )
    .unwrap()
}

#[test]
fn dns_registered() {
    let registry = unified::registry().unwrap();

    assert_eq!(registry.len(), 10);

    assert!(registry.get(&ProtocolId::new("dns").unwrap()).is_ok());
}

#[test]
fn dns_direct_protocol_decode() {
    let protocol = DnsProtocol::new().unwrap();

    let bytes = query();

    let decoded = protocol
        .decode(&bytes, DecodeMode::Strict, &ResourceLimits::default())
        .unwrap();

    assert_eq!(decoded.consumed, bytes.len());

    assert!(decoded.fields.contains_key("questions"));
}

#[test]
fn dns_protocol_roundtrip() {
    let protocol = DnsProtocol::new().unwrap();

    let bytes = query();

    let limits = ResourceLimits::default();

    let decoded = protocol
        .decode(&bytes, DecodeMode::Strict, &limits)
        .unwrap();

    let encoded = protocol.encode(&decoded.fields, &[], &limits).unwrap();

    assert_eq!(encoded, bytes);
}

#[test]
fn dns_protocol_rejects_truncation() {
    let protocol = DnsProtocol::new().unwrap();

    assert!(
        protocol
            .decode(&[0; 11], DecodeMode::Strict, &ResourceLimits::default(),)
            .is_err()
    );
}

#[test]
fn dns_is_real_packet_layer() {
    let packet = unified::decode("ipv4", &packet()).unwrap();

    assert_eq!(packet.layers.len(), 3);

    assert_eq!(packet.layers[2].protocol.as_str(), "dns",);

    assert_eq!(packet.layers[2].offset, 28);

    assert!(packet.payload.is_empty());
}

#[test]
fn dns_direct_registry_decode() {
    let packet = unified::decode("dns", &query()).unwrap();

    assert_eq!(packet.layers.len(), 1);
    assert!(packet.payload.is_empty());
}

#[test]
fn dns_field_offset_is_absolute() {
    let (_, report) = unified::inspect("ipv4", &packet()).unwrap();

    let field = report.layers[2]
        .fields
        .iter()
        .find(|field| field.name == "id")
        .unwrap();

    let span = field.span.unwrap();

    assert_eq!(span.bit_offset, 224);
    assert_eq!(span.bit_length, 16);
}

#[test]
fn dns_not_reported_as_raw_payload() {
    let (_, report) = unified::inspect("ipv4", &packet()).unwrap();

    assert_eq!(report.payload_length, 0);

    assert!(
        !report
            .findings
            .iter()
            .any(|finding| { finding.code == "RAW_PAYLOAD" })
    );
}

#[test]
fn transport_checksum_preserved() {
    let (_, report) = unified::inspect("ipv4", &packet()).unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "TRANSPORT_CHECKSUM_VALID" })
    );
}

#[test]
fn dns_candidate_detected() {
    let packet = packet();

    assert!(application::dns_candidate(&packet[20..]));
}

#[test]
fn unrelated_udp_not_dns() {
    let mut bytes = packet();

    bytes[22..24].copy_from_slice(&1234u16.to_be_bytes());

    assert!(!application::dns_candidate(&bytes[20..]));
}

#[test]
fn malformed_dns_remains_payload() {
    let bytes = construction::ipv4_udp(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
        49152,
        53,
        &[1, 2, 3],
    )
    .unwrap();

    let packet = unified::decode("ipv4", &bytes).unwrap();

    assert_eq!(packet.layers.len(), 2);

    assert_eq!(packet.payload, vec![1, 2, 3]);
}

#[test]
fn padded_dns_packet() {
    let mut bytes = packet();

    bytes.extend_from_slice(&[0; 12]);

    let (packet, report) = unified::inspect("ipv4", &bytes).unwrap();

    assert_eq!(packet.layers.len(), 3);

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "TRAILING_BYTES" })
    );
}
