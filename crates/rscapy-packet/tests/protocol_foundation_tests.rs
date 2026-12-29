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
    assert_eq!(Catalog::standard().unwrap().registry.len(), 28);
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

// Minimal standalone headers, independent of the encoders under test.
fn wire_fixture(id: &str) -> Vec<u8> {
    match id {
        "ethernet" => [vec![0; 12], vec![8, 0]].concat(),
        "vlan" => vec![0, 7, 8, 0],
        "arp" | "rarp" => [
            vec![0, 1, 8, 0, 6, 4, 0, if id == "arp" { 1 } else { 3 }],
            vec![0; 20],
        ]
        .concat(),
        "ipv4" => vec![
            0x45, 0, 0, 20, 0, 1, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ],
        "ipv6" => ipv6(59, &[]),
        "icmp" | "icmpv6" => vec![if id == "icmp" { 8 } else { 128 }, 0, 0, 0, 0, 1, 0, 2],
        "ipv6_hop" | "ipv6_destination" | "ipv6_fragment" | "ipv6_routing" => {
            vec![59, 0, 0, 0, 0, 0, 0, 0]
        }
        "tcp" => [vec![0; 12], vec![0x50, 2, 0, 1, 0, 0, 0, 0]].concat(),
        "udp" => vec![0x13, 0x88, 0x23, 0x28, 0, 8, 0, 0],
        "dns" => vec![0; 12],
        "bootp" => [vec![1, 1, 6], vec![0; 233]].concat(),
        "dhcp" => [wire_fixture("bootp"), vec![99, 130, 83, 99, 53, 1, 1, 255]].concat(),
        "dhcpv6" => vec![1, 1, 2, 3],
        "radiotap" => vec![0, 0, 8, 0, 0, 0, 0, 0],
        "dot11" => [vec![8], vec![0; 23]].concat(),
        "dot11qos" => vec![0, 0],
        "dot11elt" => vec![0, 1, b'A'],
        "dot11beacon" | "dot11proberesp" => vec![0; 12],
        "dot11assocreq" => vec![0; 4],
        "dot11reassocreq" => vec![0; 10],
        "dot11assocresp" | "dot11reassocresp" => vec![0; 6],
        _ => panic!("Missing registry fixture: {id}"),
    }
}

#[test]
fn every_registered_codec_obeys_wire_and_truncation_contracts() {
    let registry = Catalog::standard().unwrap().registry;
    let limits = ResourceLimits::default();
    let mut encoders = 0;
    for meta in registry.list() {
        let id = meta.id.as_str();
        let codec = registry.get(&meta.id).unwrap();
        let wire = wire_fixture(id);
        let layer = codec
            .decode(&wire, DecodeMode::Strict, &limits)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let header = if matches!(id, "icmp" | "icmpv6") {
            4
        } else {
            wire.len()
        };
        assert_eq!(layer.consumed, header, "{id}");
        for end in 0..header {
            assert!(
                codec
                    .decode(&wire[..end], DecodeMode::Strict, &limits)
                    .is_err(),
                "{id} accepted prefix {end}"
            );
        }
        let encoded = codec.encode(&layer.fields, &wire[header..], &limits);
        if id.starts_with("dot11") || id == "radiotap" {
            assert_eq!(codec.capabilities().encoding, Some(false));
            assert!(
                matches!(
                    encoded,
                    Err(rscapy_core::error::Error::UnsupportedOperation { .. })
                ),
                "{id}"
            );
        } else {
            assert_eq!(codec.capabilities().encoding, Some(true));
            assert_eq!(encoded.unwrap(), wire, "{id}");
            encoders += 1;
        }
    }
    assert_eq!(encoders, 18);
}

#[test]
fn every_registered_decoder_enforces_exact_field_budget() {
    let registry = Catalog::standard().unwrap().registry;
    let mut missed = Vec::new();
    for meta in registry.list() {
        let codec = registry.get(&meta.id).unwrap();
        let wire = wire_fixture(meta.id.as_str());
        let mut limits = ResourceLimits::default();
        let layer = codec.decode(&wire, DecodeMode::Strict, &limits).unwrap();
        limits.max_fields = layer.fields.len();
        codec.decode(&wire, DecodeMode::Strict, &limits).unwrap();
        limits.max_fields -= 1;
        if !matches!(codec.decode(&wire, DecodeMode::Strict, &limits), Err(rscapy_core::error::Error::ResourceLimitExceeded { resource, .. }) if resource == "fields")
        {
            missed.push(meta.id);
        }
    }
    assert!(missed.is_empty(), "Ignored field limit: {missed:?}");
}

#[test]
fn arp_construction_uses_declared_address_sizes_without_padding() {
    let codec = Catalog::standard()
        .unwrap()
        .registry
        .get(&ProtocolId::new("arp").unwrap())
        .unwrap();
    let limits = ResourceLimits::default();
    for (h, p) in [(2, 4), (6, 16)] {
        let mut fields = Fields::new();
        fields.insert("hlen".into(), FieldValue::Unsigned(h));
        fields.insert("plen".into(), FieldValue::Unsigned(p));
        let bytes = codec.encode(&fields, &[0xab], &limits).unwrap();
        let layer = codec.decode(&bytes, DecodeMode::Strict, &limits).unwrap();
        assert_eq!(&bytes[layer.consumed..], &[0xab]);
    }
}

#[test]
fn extension_spans_follow_the_actual_header_not_its_payload() {
    use rscapy_registry::inspection::FieldSpan;
    for kind in [
        ExtensionKind::HopByHop,
        ExtensionKind::Routing,
        ExtensionKind::Destination,
        ExtensionKind::Fragment,
    ] {
        let codec = ExtensionProtocol::new(kind).unwrap();
        let mut bytes = [0; 20];
        bytes[0] = 59;
        let fragment = kind == ExtensionKind::Fragment;
        bytes[1] = u8::from(!fragment);
        let layer = codec
            .decode(&bytes, DecodeMode::Strict, &ResourceLimits::default())
            .unwrap();
        assert_eq!(
            codec.field_span("next_header", &layer.fields),
            FieldSpan::new(0, 8).ok()
        );
        assert_eq!(
            codec.field_span("reserved", &layer.fields),
            fragment.then(|| FieldSpan::new(8, 8).unwrap())
        );
        assert_eq!(
            codec.field_span("body", &layer.fields),
            FieldSpan::new(16, if fragment { 48 } else { 112 }).ok()
        );
    }
}

#[test]
fn ordered_qos_cannot_bypass_context_limits() {
    use rscapy_registry::context::{DecodeContext, ParentLayer};
    let codec = Catalog::standard()
        .unwrap()
        .registry
        .get(&ProtocolId::new("dot11qos").unwrap())
        .unwrap();
    let parent = ProtocolId::new("dot11").unwrap();
    let fields = Fields::from([("FCfield".into(), FieldValue::Unsigned(128))]);
    let parents = [ParentLayer {
        protocol: &parent,
        fields: &fields,
    }];
    let decode = |limits: &ResourceLimits| {
        codec.decode_with_context(
            &[0; 6],
            &DecodeContext {
                parents: &parents,
                mode: DecodeMode::Strict,
                offset: 24,
                limits,
            },
        )
    };
    let mut limits = ResourceLimits::default();
    assert_eq!(decode(&limits).unwrap().consumed, 6);
    limits.max_fields = 1;
    assert!(decode(&limits).is_err());
    limits.max_packet_size = 5;
    limits.max_fields = 100;
    assert!(decode(&limits).is_err());
}

#[test]
fn dhcp_option_limit_includes_generated_message_type_exactly_once() {
    use rscapy_core::error::Error;

    let codec = DhcpProtocol::new(Kind::Dhcp).unwrap();
    let mut limits = ResourceLimits::default();
    limits.max_collection_items = 1;
    let option = |code, byte| {
        FieldValue::Structure(Fields::from([
            ("code".into(), FieldValue::Unsigned(code)),
            ("data".into(), FieldValue::Bytes(vec![byte])),
        ]))
    };
    let fields = |items| Fields::from([("options".into(), FieldValue::Sequence(items))]);
    let extra = fields(vec![option(224, 0xaa)]);
    let explicit = fields(vec![option(53, 1), option(224, 0xaa)]);
    for input in [&extra, &explicit] {
        assert_eq!(
            codec.encode(input, &[], &limits),
            Err(Error::ResourceLimitExceeded {
                resource: "collection_items".into(),
                limit: 1,
                actual: 2,
            })
        );
    }
    let default = codec.encode(&Fields::new(), &[], &limits).unwrap();
    let single = codec
        .encode(&fields(vec![option(53, 1)]), &[], &limits)
        .unwrap();
    assert_eq!(default, single);
    assert_eq!(&single[240..], &[53, 1, 1, 255]);
    limits.max_collection_items = 2;
    let encoded = codec.encode(&extra, &[], &limits).unwrap();
    assert_eq!(encoded, codec.encode(&explicit, &[], &limits).unwrap());
    assert_eq!(&encoded[240..], &[53, 1, 1, 224, 1, 0xaa, 255]);
    let decoded = codec.decode(&encoded, DecodeMode::Strict, &limits).unwrap();
    assert_eq!(
        codec.encode(&decoded.fields, &[], &limits).unwrap(),
        encoded
    );
}

#[test]
fn dhcp_padding_and_end_do_not_consume_option_budget() {
    let codec = DhcpProtocol::new(Kind::Dhcp).unwrap();
    let mut wire = wire_fixture("dhcp");
    wire.truncate(240);
    wire.extend_from_slice(&[0, 53, 1, 1, 0, 255, 0, 0]);
    let mut limits = ResourceLimits::default();
    limits.max_collection_items = 1;
    let decoded = codec.decode(&wire, DecodeMode::Strict, &limits).unwrap();
    assert_eq!(codec.encode(&decoded.fields, &[], &limits).unwrap(), wire);
}

#[test]
fn dhcp_preserves_padding_and_unknown_options_without_hiding_edits() {
    let codec = DhcpProtocol::new(Kind::Dhcp).unwrap();
    let mut limits = ResourceLimits::default();
    let mut wire = wire_fixture("dhcp");
    wire.pop();
    wire.extend_from_slice(&[0, 224, 2, 0xaa, 0xbb, 255, 0, 0]);
    let mut decoded = codec.decode(&wire, DecodeMode::Strict, &limits).unwrap();
    assert_eq!(
        codec.encode(&decoded.fields, &[], &limits).unwrap().len(),
        wire.len()
    );
    assert_eq!(codec.encode(&decoded.fields, &[], &limits).unwrap(), wire);
    decoded
        .fields
        .insert("xid".into(), FieldValue::Unsigned(23));
    let edited = codec.encode(&decoded.fields, &[], &limits).unwrap();
    wire[7] = 23;
    assert_eq!(edited, wire);
    limits.max_packet_size = wire.len() - 1;
    assert!(codec.encode(&decoded.fields, &[], &limits).is_err());
    limits.max_packet_size = wire.len();
    decoded
        .fields
        .insert("message_type".into(), FieldValue::Unsigned(3));
    let changed = codec.encode(&decoded.fields, &[], &limits).unwrap();
    assert_eq!(changed[242], 3);
    assert!(changed.windows(4).any(|w| w == [224, 2, 0xaa, 0xbb]));
    limits.max_collection_items = 1;
    assert!(codec.decode(&wire, DecodeMode::Strict, &limits).is_err());
    assert!(codec.encode(&decoded.fields, &[], &limits).is_err());
}

#[test]
fn dhcp_message_type_accepts_one_source_but_rejects_ambiguous_values() {
    let codec = DhcpProtocol::new(Kind::Dhcp).unwrap();
    let limits = ResourceLimits::default();
    let option = |value: &[u8]| {
        FieldValue::Structure(Fields::from([
            ("code".into(), FieldValue::Unsigned(53)),
            ("data".into(), FieldValue::Bytes(value.to_vec())),
        ]))
    };
    let mut fields = Fields::from([("options".into(), FieldValue::Sequence(vec![option(&[3])]))]);
    let encode = |fields: &Fields| codec.encode(fields, &[], &limits);
    assert_eq!(&encode(&fields).unwrap()[240..], &[53, 1, 3, 255]);
    fields.insert("message_type".into(), FieldValue::Auto);
    assert_eq!(encode(&fields).unwrap()[242], 3);
    fields.insert("message_type".into(), FieldValue::Unsigned(3));
    assert_eq!(encode(&fields).unwrap()[242], 3);
    for values in [
        vec![option(&[1])],
        vec![option(&[])],
        vec![option(&[0])],
        vec![option(&[3, 4])],
        vec![option(&[3]), option(&[3])],
    ] {
        fields.insert("options".into(), FieldValue::Sequence(values));
        assert!(encode(&fields).is_err());
    }
    fields.remove("options");
    assert_eq!(&encode(&fields).unwrap()[240..], &[53, 1, 3, 255]);
    for scalar in [0, 256] {
        fields.insert("message_type".into(), FieldValue::Unsigned(scalar));
        assert!(encode(&fields).is_err());
    }
    assert_eq!(&encode(&Fields::new()).unwrap()[240..], &[53, 1, 1, 255]);
}

#[test]
fn dhcp_message_type_edits_keep_unknown_options_padding_and_trailing_bytes() {
    let codec = DhcpProtocol::new(Kind::Dhcp).unwrap();
    let limits = ResourceLimits::default();
    let mut wire = wire_fixture("dhcp");
    wire.truncate(240);
    // Include a message-type lookalike inside an unknown option.
    wire.extend_from_slice(&[0, 224, 3, 53, 1, 1, 0, 53, 1, 1, 0, 255, 0, 42]);
    for (scalar, option, expected) in [(1, 3, 3), (3, 1, 3), (3, 3, 3), (2, 3, 0)] {
        let mut fields = codec
            .decode(&wire, DecodeMode::Strict, &limits)
            .unwrap()
            .fields;
        fields.insert("message_type".into(), FieldValue::Unsigned(scalar));
        let Some(FieldValue::Sequence(options)) = fields.get_mut("options") else {
            panic!()
        };
        let FieldValue::Structure(item) = &mut options[1] else {
            panic!()
        };
        item.insert("data".into(), FieldValue::Bytes(vec![option]));
        let result = codec.encode(&fields, &[], &limits);
        if expected == 0 {
            assert!(result.is_err());
        } else {
            let mut changed = wire.clone();
            changed[249] = expected;
            assert_eq!(result.unwrap(), changed);
        }
    }
}

#[test]
fn icmp_common_header_keeps_echo_identifiers_sequence_and_odd_payload() {
    use rscapy_core::checksum::internet_checksum;
    use rscapy_registry::inspection::FieldSpan;

    let registry = Catalog::standard().unwrap().registry;
    let limits = ResourceLimits::default();
    for (id, types) in [("icmp", [8, 0]), ("icmpv6", [128, 129])] {
        let codec = registry.get(&ProtocolId::new(id).unwrap()).unwrap();
        for kind in types {
            let wire = [kind, 0, 0x12, 0x34, 0xab, 0xcd, 0, 7, 1, 2, 3];
            for end in 4..=wire.len() {
                let bytes = &wire[..end];
                let mut layer = codec.decode(bytes, DecodeMode::Strict, &limits).unwrap();
                assert_eq!(layer.consumed, 4);
                assert_eq!(
                    codec.field_span("checksum", &layer.fields),
                    FieldSpan::new(16, 16).ok()
                );
                assert_eq!(codec.field_span("id", &layer.fields), None);
                assert_eq!(
                    codec.encode(&layer.fields, &bytes[4..], &limits).unwrap(),
                    bytes
                );
                if id == "icmp" && end >= 8 {
                    layer.fields.insert("checksum".into(), FieldValue::Auto);
                    let encoded = codec.encode(&layer.fields, &bytes[4..], &limits).unwrap();
                    assert_eq!(internet_checksum(&encoded), 0);
                    assert_eq!(&encoded[4..], &bytes[4..]);
                }
            }
        }
    }
}
