use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};

use rscapy_fields::value::Fields;

use rscapy_packet::checked::CheckedPipeline;
use rscapy_packet::standard::{Kind, StandardProtocol, bindings, registry};

use rscapy_packet::standard::analysis::analyze;
use rscapy_packet::wire::WirePolicy;

use rscapy_registry::protocol::Protocol;

const ARP_FRAME: &[u8] = &[
    255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1,
    192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1,
];

#[test]
fn registered_protocols() {
    assert_eq!(registry().unwrap().len(), 10);
}

#[test]
fn ethernet_arp_decode() {
    let (packet, report) = analyze("ethernet", ARP_FRAME, DecodeMode::Strict).unwrap();

    assert_eq!(packet.layers.len(), 2);
    assert_eq!(packet.layers[1].protocol.as_str(), "arp");
    assert_eq!(report.errors(), 0);

    let span = report.field(1, "operation").unwrap().span.unwrap();

    assert_eq!(span.bit_offset, 160);
}

#[test]
fn arp_advisor() {
    let (_, report) = analyze("ethernet", ARP_FRAME, DecodeMode::Strict).unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "ARP_REQUEST" })
    );
}

#[test]
fn ethernet_arp_roundtrip() {
    let registry = registry().unwrap();
    let bindings = bindings();
    let limits = ResourceLimits::default();

    let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);

    let packet = pipeline
        .decode(
            ProtocolId::new("ethernet").unwrap(),
            ARP_FRAME,
            DecodeMode::Strict,
        )
        .unwrap();

    let wire = pipeline.encode(&packet, WirePolicy::manual()).unwrap();

    assert_eq!(wire.bytes(), ARP_FRAME);
}

#[test]
fn arp_default_construction() {
    let protocol = StandardProtocol::new(Kind::Arp).unwrap();

    let data = protocol
        .encode(&Fields::new(), &[], &ResourceLimits::default())
        .unwrap();

    assert_eq!(data.len(), 28);
    assert_eq!(&data[4..8], &[6, 4, 0, 1]);
}

#[test]
fn truncated_ethernet() {
    assert!(analyze("ethernet", &[0; 13], DecodeMode::Strict,).is_err());
}

#[test]
fn truncated_ipv4() {
    assert!(analyze("ipv4", &[0x45, 0, 0], DecodeMode::Strict,).is_err());
}

#[test]
fn ipv4_default_checksum() {
    let protocol = StandardProtocol::new(Kind::Ipv4).unwrap();

    let data = protocol
        .encode(&Fields::new(), &[], &ResourceLimits::default())
        .unwrap();

    assert_eq!(rscapy_core::checksum::internet_checksum(&data), 0,);
}

#[test]
fn udp_base_header() {
    let (_, report) = analyze("udp", &[0, 53, 18, 52, 0, 8, 0, 0], DecodeMode::Strict).unwrap();

    assert!(report.field(0, "sport").is_some());
}

#[test]
fn ipv6_base_header() {
    let mut bytes = [0; 40];

    bytes[0] = 0x60;
    bytes[6] = 59;
    bytes[7] = 64;

    let (packet, _) = analyze("ipv6", &bytes, DecodeMode::Strict).unwrap();

    assert_eq!(packet.layers.len(), 1);
}

#[test]
fn stacked_vlan() {
    let mut bytes = vec![0; 12];

    bytes.extend_from_slice(&[0x88, 0xa8, 0, 100, 0x81, 0, 0, 200, 0x12, 0x34, 0xaa]);

    let (packet, _) = analyze("ethernet", &bytes, DecodeMode::Strict).unwrap();

    assert_eq!(packet.layers.len(), 3);
    assert_eq!(packet.payload, vec![0xaa]);
}

#[test]
fn tcp_base_header() {
    let mut bytes = [0; 20];

    bytes[12] = 0x50;
    bytes[13] = 2;

    let (_, report) = analyze("tcp", &bytes, DecodeMode::Strict).unwrap();

    assert!(report.field(0, "flags").is_some());
}

#[test]
fn icmp_checksum() {
    let protocol = StandardProtocol::new(Kind::Icmp).unwrap();

    let data = protocol
        .encode(&Fields::new(), &[1, 2, 3, 4], &ResourceLimits::default())
        .unwrap();

    assert_eq!(rscapy_core::checksum::internet_checksum(&data), 0,);
}

#[test]
fn unknown_payload_preserved() {
    let mut bytes = vec![0; 14];

    bytes[12] = 0x12;
    bytes[13] = 0x34;
    bytes.extend_from_slice(&[1, 2, 3]);

    let (packet, _) = analyze("ethernet", &bytes, DecodeMode::Strict).unwrap();

    assert_eq!(packet.payload, vec![1, 2, 3]);
}

#[test]
fn rarp_frames_preserve_padding_and_absolute_spans() {
    for operation in [3, 4] {
        let mut frame = ARP_FRAME.to_vec();
        frame[12..14].copy_from_slice(&0x8035u16.to_be_bytes());
        frame[21] = operation;
        frame[32..38].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        if operation == 3 {
            frame[28..32].fill(0);
            frame[38..42].fill(0);
        }
        frame.extend_from_slice(&[0xaa; 18]);
        for tagged in [false, true] {
            if tagged {
                frame.splice(12..12, [0x81, 0, 0, 7]);
            }
            let (packet, report) = analyze("ethernet", &frame, DecodeMode::Strict).unwrap();
            let index = 1 + usize::from(tagged);
            assert_eq!(packet.layers[index].protocol.as_str(), "rarp");
            assert_eq!(
                report.field(index, "tpa").unwrap().span.unwrap().bit_offset,
                8 * (38 + 4 * usize::from(tagged))
            );
            let registry = registry().unwrap();
            let bindings = bindings();
            let limits = ResourceLimits::default();
            let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);
            assert_eq!(
                pipeline
                    .encode(&packet, WirePolicy::manual())
                    .unwrap()
                    .bytes(),
                frame
            );
        }
    }
}

#[test]
fn rarp_strict_rejects_malformed_and_permissive_preserves_unknown() {
    let protocol = StandardProtocol::rarp().unwrap();
    let limits = ResourceLimits::default();
    let mut bytes = protocol.encode(&Fields::new(), &[], &limits).unwrap();
    for end in 0..28 {
        assert!(
            protocol
                .decode(&bytes[..end], DecodeMode::Strict, &limits)
                .is_err()
        );
    }
    for (pos, value) in [(4, 0), (5, 0), (4, 5), (5, 3), (4, 255), (7, 99)] {
        let mut malformed = bytes.clone();
        malformed[pos] = value;
        assert!(
            protocol
                .decode(&malformed, DecodeMode::Strict, &limits)
                .is_err()
        );
    }
    bytes[7] = 99;
    let layer = protocol
        .decode(&bytes, DecodeMode::Permissive, &limits)
        .unwrap();
    assert_eq!(protocol.encode(&layer.fields, &[], &limits).unwrap(), bytes);
}

#[test]
fn rarp_variable_addresses_and_limits() {
    use rscapy_fields::value::FieldValue::{Bytes, Unsigned};
    let protocol = StandardProtocol::rarp().unwrap();
    let mut limits = ResourceLimits::default();
    let mut fields = Fields::from([
        ("htype".into(), Unsigned(42)),
        ("ptype".into(), Unsigned(0x88b5)),
        ("hlen".into(), Unsigned(8)),
        ("plen".into(), Unsigned(2)),
        ("operation".into(), Unsigned(4)),
        ("tpa".into(), Bytes(vec![17, 18])),
    ]);
    let bytes = protocol.encode(&fields, &[], &limits).unwrap();
    let layer = protocol
        .decode(&bytes, DecodeMode::Strict, &limits)
        .unwrap();
    assert_eq!(layer.fields["tpa"], fields["tpa"]);
    assert_eq!(
        protocol
            .field_span("tha", &layer.fields)
            .unwrap()
            .bit_offset,
        144
    );
    fields.insert("tha".into(), Bytes(vec![1; 7]));
    assert!(protocol.encode(&fields, &[], &limits).is_err());
    fields.remove("tha");
    fields.insert("plen".into(), Unsigned(255));
    fields.remove("tpa");
    assert_eq!(protocol.encode(&fields, &[], &limits).unwrap().len(), 534);
    limits.max_packet_size = 533;
    assert!(protocol.encode(&fields, &[], &limits).is_err());
}
