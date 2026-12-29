use rscapy_core::{error::Error, types::DecodeMode};
use rscapy_fields::value::FieldValue;
use rscapy_packet::{
    standard::{catalog::Catalog, dns, dns_protocol::DnsProtocol, workbench},
    wire::{ValidationPolicy, WireMode, WirePolicy},
};
use rscapy_registry::protocol::Protocol;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99,
    111, 109, 0, 0, 1, 0, 1,
];

#[test]
fn dns_query_decodes() {
    let message = dns::parse(QUERY).unwrap();

    assert_eq!(message.id, 0x1234);
    assert!(!message.is_response());
    assert_eq!(message.questions.len(), 1);
    assert_eq!(message.questions[0].name, "example.com.");
}

#[test]
fn dns_query_type() {
    let message = dns::parse(QUERY).unwrap();

    assert_eq!(message.questions[0].qtype, 1);
    assert_eq!(dns::type_name(message.questions[0].qtype), "A");
}

fn compressed_response() -> Vec<u8> {
    let mut response = QUERY.to_vec();

    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;

    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    response
}

#[test]
fn dns_response_with_compression() {
    let message = dns::parse(&compressed_response()).unwrap();

    assert!(message.is_response());
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].ttl, 60);
    assert_eq!(message.answers[0].name, "example.com.");
    assert!(dns::render(&message).contains("192.0.2.1"));
}

#[test]
fn dns_strict_rejects_inconsistent_section_counts() {
    let query = [
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ];
    let catalog = Catalog::standard().unwrap();
    for (field, value) in [
        ("qdcount", 2),
        ("qdcount", 0),
        ("ancount", 1),
        ("nscount", 1),
        ("arcount", 1),
    ] {
        let mut packet = catalog.decode("dns", &query).unwrap();
        catalog
            .set_field(&mut packet, 0, field, FieldValue::Unsigned(value))
            .unwrap();
        assert!(
            matches!(
                catalog.try_encode(&packet, WirePolicy::default()),
                Err(Error::InvalidField { .. })
            ),
            "{field}={value}"
        );
    }
}

#[test]
fn dns_strict_cannot_relabel_an_answer_as_authority() {
    let catalog = Catalog::standard().unwrap();
    let mut packet = catalog.decode("dns", &compressed_response()).unwrap();
    for (field, value) in [("ancount", 0), ("nscount", 1)] {
        catalog
            .set_field(&mut packet, 0, field, FieldValue::Unsigned(value))
            .unwrap();
    }
    assert!(catalog.encode(&packet, WirePolicy::default()).is_err());
}

#[test]
fn dns_count_validation_follows_policy_not_wire_mode() {
    let catalog = Catalog::standard().unwrap();
    let mut packet = catalog.decode("dns", QUERY).unwrap();
    catalog
        .set_field(&mut packet, 0, "arcount", FieldValue::Unsigned(1))
        .unwrap();
    let mut expected = QUERY.to_vec();
    expected[11] = 1;
    for policy in [
        WirePolicy::manual(),
        WirePolicy {
            validation: ValidationPolicy::Permissive,
            ..WirePolicy::default()
        },
        WirePolicy {
            validation: ValidationPolicy::Disabled,
            ..WirePolicy::default()
        },
    ] {
        assert_eq!(catalog.encode(&packet, policy).unwrap().bytes(), expected);
    }
    let strict_manual = WirePolicy {
        mode: WireMode::Manual,
        ..WirePolicy::default()
    };
    assert!(catalog.encode(&packet, strict_manual).is_err());
}

#[test]
fn dns_strict_preserves_compressed_sections_and_header_edits() {
    let mut response = compressed_response();
    response[9] = 1;
    response[11] = 1;
    // Authority NS ns.example.com. and its additional A record.
    response.extend_from_slice(&[
        0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5, 2, b'n', b's', 0xc0, 12,
    ]);
    response.extend_from_slice(&[
        2, b'n', b's', 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 2,
    ]);
    let catalog = Catalog::standard().unwrap();
    let mut packet = catalog.decode("dns", &response).unwrap();
    let policy = WirePolicy::default();
    assert_eq!(catalog.encode(&packet, policy).unwrap().bytes(), response);

    for (field, value) in [("id", 0xabcd), ("flags", 0x8580)] {
        catalog
            .set_field(&mut packet, 0, field, FieldValue::Unsigned(value))
            .unwrap();
    }
    catalog
        .set_field(&mut packet, 0, "qdcount", FieldValue::Auto)
        .unwrap();
    packet.layers[0].fields.remove("ancount");
    let wire = catalog.encode(&packet, policy).unwrap();
    response[..4].copy_from_slice(&[0xab, 0xcd, 0x85, 0x80]);
    assert_eq!(wire.bytes(), response);
    DnsProtocol::new()
        .unwrap()
        .decode(wire.bytes(), DecodeMode::Strict, &catalog.limits)
        .unwrap();
}

#[test]
fn dns_strict_checks_template_boundaries() {
    let catalog = Catalog::standard().unwrap();
    let mut packet = catalog.decode("dns", &[0; 12]).unwrap();
    let policy = WirePolicy::default();
    assert_eq!(catalog.encode(&packet, policy).unwrap().bytes(), &[0; 12]);
    for length in [0, 11, 13, 65_536] {
        packet.layers[0]
            .fields
            .insert("_header".into(), FieldValue::Bytes(vec![0; length]));
        assert!(catalog.encode(&packet, policy).is_err(), "length={length}");
        if length < 12 {
            assert!(catalog.encode(&packet, WirePolicy::manual()).is_err());
        }
    }
}

#[test]
fn dns_strict_checks_compression_against_the_edited_header() {
    let catalog = Catalog::standard().unwrap();
    let mut packet = catalog.decode("dns", QUERY).unwrap();
    // A malformed name points into the ID. It resolves as root before the edit,
    // but the emitted ID would make the label length invalid.
    let template = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 1, 0, 1];
    packet.layers[0]
        .fields
        .insert("_header".into(), FieldValue::Bytes(template));
    catalog
        .set_field(&mut packet, 0, "id", FieldValue::Unsigned(0x4000))
        .unwrap();
    assert!(catalog.encode(&packet, WirePolicy::default()).is_err());
}

#[test]
fn dns_pointer_cycle_rejected() {
    let mut offset = 0;

    assert!(dns::read_name(&[0xc0, 0], &mut offset).is_err());
}

#[test]
fn dns_truncated_header() {
    assert!(dns::parse(&[0; 11]).is_err());
}

#[test]
fn dns_truncated_question() {
    assert!(dns::parse(&QUERY[..QUERY.len() - 1]).is_err());
}

#[test]
fn dns_direct_decode_applies_the_item_budget_before_reading_questions() {
    let mut catalog = Catalog::standard().unwrap();
    let dns = DnsProtocol::new().unwrap();
    let bytes =
        workbench::parse_hex("1234010000020000000000000161000001000101620000010001").unwrap();
    catalog.limits.max_collection_items = 1;
    for mode in [DecodeMode::Strict, DecodeMode::Permissive] {
        for input in [&bytes[..], &bytes[..12]] {
            assert!(matches!(dns.decode(input, mode, &catalog.limits),
                Err(Error::ResourceLimitExceeded { ref resource, limit: 1, actual: 2 })
                    if resource == "collection_items"));
        }
    }
    for limit in [2, 3] {
        catalog.limits.max_collection_items = limit;
        let decoded = dns
            .decode(&bytes, DecodeMode::Strict, &catalog.limits)
            .unwrap();
        assert!(
            matches!(&decoded.fields["questions"], FieldValue::Sequence(items) if items.len() == 2)
        );
        // Catalog accounting includes the three nested members of each question.
        assert!(matches!(
            catalog.try_decode("dns", &bytes),
            Err(Error::ResourceLimitExceeded { actual: 8, .. })
        ));
    }
    catalog.limits.max_collection_items = 8;
    assert!(catalog.try_decode("dns", &bytes).is_ok());
    assert!(
        dns.decode(&bytes[..12], DecodeMode::Strict, &catalog.limits)
            .is_err()
    );
}

#[test]
fn dns_direct_limit_counts_records_across_all_sections() {
    let dns = DnsProtocol::new().unwrap();
    let mut limits = rscapy_core::limits::ResourceLimits::default();
    for section in [7, 9, 11] {
        let mut bytes = compressed_response();
        bytes[7] = 0;
        bytes[section] = 1;
        limits.max_collection_items = 1;
        assert!(matches!(
            dns.decode(&bytes, DecodeMode::Strict, &limits),
            Err(Error::ResourceLimitExceeded {
                limit: 1,
                actual: 2,
                ..
            })
        ));
        limits.max_collection_items = 2;
        assert!(dns.decode(&bytes, DecodeMode::Strict, &limits).is_ok());
    }
    let mut over_cap = [0; 12];
    over_cap[4..6].copy_from_slice(&1025u16.to_be_bytes());
    limits.max_collection_items = 2048;
    assert!(matches!(dns.decode(&over_cap, DecodeMode::Strict, &limits),
        Err(Error::InvalidField { ref reason, .. }) if reason.contains("item count limit")));
}

#[test]
fn dns_item_limit() {
    let mut packet = vec![0; 12];

    packet[4] = 255;
    packet[5] = 255;

    assert!(dns::parse(&packet).is_err());
}

#[test]
fn dns_all_query_truncations() {
    for length in 0..QUERY.len() {
        assert!(dns::parse(&QUERY[..length]).is_err());
    }
}

#[test]
fn dns_workbench() {
    let result = workbench::inspect("dns", QUERY).unwrap();

    assert!(result.contains("example.com."));
    assert!(result.contains("DNS Query"));
}

#[test]
fn dns_root_name() {
    let mut offset = 0;

    assert_eq!(dns::read_name(&[0], &mut offset).unwrap(), ".",);
}

#[test]
fn dns_binary_label_is_escaped() {
    let mut offset = 0;

    let name = dns::read_name(&[1, 0xff, 0], &mut offset).unwrap();

    let expected = format!("{}255.", char::from(92));

    assert_eq!(name, expected);
}

#[test]
fn dns_trailing_data_rejected() {
    let mut data = QUERY.to_vec();
    data.push(0xff);

    assert!(dns::parse(&data).is_err());
}
