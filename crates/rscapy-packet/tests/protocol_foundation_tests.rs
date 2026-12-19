use rscapy_core::{
    limits::ResourceLimits,
    types::{DecodeMode, ProtocolId},
};

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_registry::protocol::Protocol;

use rscapy_packet::standard::{
    catalog::{Catalog, UdpBinding},
    dhcp_protocol::{DhcpProtocol, Kind},
    extension_protocol::ExtensionProtocol,
    ipv6_extensions::ExtensionKind,
    manipulation::replace_bytes,
    unified,
};

fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut result = vec![0; 40];

    result[0] = 0x60;

    result[4..6].copy_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());

    result[6] = next;

    result[7] = 64;

    result.extend_from_slice(payload);

    result
}

#[test]
fn catalog_protocol_count() {
    assert_eq!(Catalog::standard().unwrap().registry.len(), 17,);
}

#[test]
fn unified_extension_chain() {
    let packet = ipv6(
        0,
        &[
            60, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 8, 0, 0,
        ],
    );

    let decoded = unified::decode("ipv6", &packet).unwrap();

    let names: Vec<_> = decoded
        .layers
        .iter()
        .map(|layer| layer.protocol.as_str())
        .collect();

    assert_eq!(names, ["ipv6", "ipv6_hop", "ipv6_destination", "udp",],);

    assert_eq!(decoded.layers[3].offset, 56,);
}

#[test]
fn fragmented_packet_stops_before_udp() {
    let packet = ipv6(44, &[17, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 2, 0, 8, 0, 0]);

    let decoded = unified::decode("ipv6", &packet).unwrap();

    assert_eq!(decoded.layers.len(), 2,);

    assert_eq!(decoded.payload.len(), 8,);
}

#[test]
fn extension_roundtrip() {
    let protocol = ExtensionProtocol::new(ExtensionKind::Destination).unwrap();

    let limits = ResourceLimits::default();

    let bytes = [59, 0, 0x22, 2, 0xaa, 0xbb, 0, 0];

    let decoded = protocol
        .decode(&bytes, DecodeMode::Strict, &limits)
        .unwrap();

    let encoded = protocol.encode(&decoded.fields, &[], &limits).unwrap();

    assert_eq!(encoded, bytes,);
}

#[test]
fn fragment_header_roundtrip() {
    let protocol = ExtensionProtocol::new(ExtensionKind::Fragment).unwrap();

    let limits = ResourceLimits::default();

    let bytes = [17, 0, 0, 1, 0x12, 0x34, 0x56, 0x78];

    let decoded = protocol
        .decode(&bytes, DecodeMode::Strict, &limits)
        .unwrap();

    assert_eq!(
        protocol.encode(&decoded.fields, &[], &limits,).unwrap(),
        bytes,
    );
}

#[test]
fn dhcp_builder_default() {
    let protocol = DhcpProtocol::new(Kind::Dhcp).unwrap();

    let limits = ResourceLimits::default();

    let bytes = protocol.encode(&Fields::new(), &[], &limits).unwrap();

    let decoded = protocol
        .decode(&bytes, DecodeMode::Strict, &limits)
        .unwrap();

    assert_eq!(
        decoded.fields.get("message_type"),
        Some(&FieldValue::Unsigned(1)),
    );
}

#[test]
fn bootp_builder() {
    let protocol = DhcpProtocol::new(Kind::Bootp).unwrap();

    let bytes = protocol
        .encode(&Fields::new(), &[], &ResourceLimits::default())
        .unwrap();

    assert_eq!(bytes.len(), 236,);
}

#[test]
fn dhcpv6_builder() {
    let protocol = DhcpProtocol::new(Kind::Dhcpv6).unwrap();

    let limits = ResourceLimits::default();

    let mut fields = Fields::new();

    fields.insert("xid".into(), FieldValue::Unsigned(0x123456));

    assert_eq!(
        protocol.encode(&fields, &[], &limits,).unwrap(),
        [1, 0x12, 0x34, 0x56],
    );
}

#[test]
fn dhcpv6_transaction_overflow() {
    let protocol = DhcpProtocol::new(Kind::Dhcpv6).unwrap();

    let mut fields = Fields::new();

    fields.insert("xid".into(), FieldValue::Unsigned(0x1000000));

    assert!(
        protocol
            .encode(&fields, &[], &ResourceLimits::default(),)
            .is_err()
    );
}

#[test]
fn raw_replace() {
    assert_eq!(
        replace_bytes(&[0, 1, 2, 3], 1, 2, &[0xaa, 0xbb], 32,).unwrap(),
        [0, 0xaa, 0xbb, 3],
    );
}

#[test]
fn raw_insert() {
    assert_eq!(replace_bytes(&[1, 2], 1, 0, &[3], 32,).unwrap(), [1, 3, 2],);
}

#[test]
fn raw_delete() {
    assert_eq!(replace_bytes(&[1, 2, 3], 1, 1, &[], 32,).unwrap(), [1, 3],);
}

#[test]
fn raw_boundary_error() {
    assert!(replace_bytes(&[0; 4], 3, 2, &[], 32,).is_err());
}

#[test]
fn raw_limit_error() {
    assert!(replace_bytes(&[0; 4], 2, 0, &[0; 8], 8,).is_err());
}

#[test]
fn raw_integer_overflow() {
    assert!(replace_bytes(&[0; 4], usize::MAX, 2, &[], 32,).is_err());
}

#[test]
fn structured_field_edit() {
    let catalog = Catalog::standard().unwrap();

    let mut packet = catalog.decode("ipv6", &ipv6(59, &[])).unwrap();

    catalog
        .set_field(&mut packet, 0, "hop_limit", FieldValue::Unsigned(32))
        .unwrap();

    assert_eq!(
        packet.layers[0].fields.get("hop_limit"),
        Some(&FieldValue::Unsigned(32)),
    );
}

#[test]
fn unknown_field_rejected() {
    let catalog = Catalog::standard().unwrap();

    let mut packet = catalog.decode("ipv6", &ipv6(59, &[])).unwrap();

    assert!(
        catalog
            .set_field(&mut packet, 0, "unknown", FieldValue::Unsigned(1),)
            .is_err()
    );
}

#[test]
fn payload_mutation() {
    let catalog = Catalog::standard().unwrap();

    let mut packet = catalog.decode("ipv6", &ipv6(59, &[])).unwrap();

    catalog.replace_payload(&mut packet, vec![1, 2, 3]).unwrap();

    assert_eq!(packet.payload, [1, 2, 3],);
}

#[test]
fn custom_udp_binding() {
    let mut catalog = Catalog::standard().unwrap();

    catalog
        .bind_udp(UdpBinding {
            protocol: ProtocolId::new("dns").unwrap(),
            source: None,
            destination: Some(5300),
        })
        .unwrap();

    let dns = rscapy_packet::standard::construction::dns_query("example.com", 1).unwrap();

    let packet = rscapy_packet::standard::construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        5300,
        &dns,
    )
    .unwrap();

    let decoded = catalog.decode("ipv4", &packet).unwrap();

    assert_eq!(decoded.layers.last().unwrap().protocol.as_str(), "dns",);
}

#[test]
fn binding_requires_port() {
    let mut catalog = Catalog::standard().unwrap();

    assert!(
        catalog
            .bind_udp(UdpBinding {
                protocol: ProtocolId::new("dns").unwrap(),
                source: None,
                destination: None,
            })
            .is_err()
    );
}

#[test]
fn binding_requires_registered_protocol() {
    let mut catalog = Catalog::standard().unwrap();

    assert!(
        catalog
            .bind_udp(UdpBinding {
                protocol: ProtocolId::new("unknown").unwrap(),
                source: Some(1234),
                destination: None,
            })
            .is_err()
    );
}
