use rscapy_fields::value::FieldValue;

use rscapy_packet::{field_engine, standard::construction};

fn packet() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        b"Hello",
    )
    .unwrap()
}

#[test]
fn snapshot_has_real_protocol_and_range() {
    let bytes = packet();

    let layer = field_engine::inspect_layer("ipv4", &bytes, 0).unwrap();

    assert_eq!(layer.protocol, "ipv4");
    assert_eq!(layer.index, 0);
    assert_eq!(layer.offset, 0);
    assert_eq!(layer.length, 20);
}

#[test]
fn snapshot_excludes_internal_fields() {
    let layer = field_engine::inspect_layer("ipv4", &packet(), 0).unwrap();

    assert!(layer.fields.keys().all(|name| { !name.starts_with("_") }));

    assert!(layer.field("_header").is_err());
}

#[test]
fn lookup_udp_by_name() {
    let layer = field_engine::find_layer("ipv4", &packet(), "udp", 0).unwrap();

    assert_eq!(layer.index, 1);
    assert_eq!(layer.offset, 20);
    assert_eq!(layer.length, 8);
}

#[test]
fn missing_occurrence_is_rejected() {
    assert!(field_engine::find_layer("ipv4", &packet(), "udp", 1).is_err());
}

#[test]
fn reads_typed_udp_port() {
    assert_eq!(
        field_engine::read_field("ipv4", &packet(), 1, "dport").unwrap(),
        FieldValue::Unsigned(9000),
    );
}

#[test]
fn unknown_field_is_rejected() {
    assert!(field_engine::read_field("ipv4", &packet(), 0, "missing").is_err());
}

#[test]
fn layer_bytes_matches_wire_range() {
    let bytes = packet();

    assert_eq!(
        field_engine::layer_bytes("ipv4", &bytes, 1).unwrap(),
        bytes[20..28],
    );
}

#[test]
fn field_edit_preserves_original() {
    let original = packet();

    let edited =
        field_engine::edit_field("ipv4", &original, 0, "ttl", FieldValue::Unsigned(32)).unwrap();

    assert_eq!(edited[8], 32);
    assert_ne!(original[8], 32);
    assert_eq!(original.len(), edited.len());
}

#[test]
fn incompatible_field_type_rejected() {
    assert!(
        field_engine::edit_field("ipv4", &packet(), 0, "ttl", FieldValue::Text("32".into()),)
            .is_err()
    );
}

#[test]
fn overflowing_field_is_rejected() {
    assert!(
        field_engine::edit_field("ipv4", &packet(), 0, "ttl", FieldValue::Unsigned(256),).is_err()
    );
}

#[test]
fn mismatched_root_protocol_rejected() {
    assert!(
        field_engine::edit_field("ipv6", &packet(), 0, "ttl", FieldValue::Unsigned(32),).is_err()
    );
}

#[test]
fn invalid_layer_index_rejected() {
    assert!(field_engine::inspect_layer("ipv4", &packet(), 100).is_err());
}
