use rscapy_fields::value::{FieldValue, Fields};

use rscapy_packet::{
    generic_engine::{MAX_DRAFT_BYTES, MAX_DRAFT_LAYERS, PacketDraft},
    standard::{catalog::Catalog, construction},
    wire::WirePolicy,
};

fn original() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        b"Hello",
    )
    .unwrap()
}

fn ip_fields() -> Fields {
    Fields::from([
        ("src".into(), FieldValue::Bytes(vec![192, 0, 2, 1])),
        ("dst".into(), FieldValue::Bytes(vec![192, 0, 2, 2])),
    ])
}

fn udp_fields() -> Fields {
    Fields::from([
        ("sport".into(), FieldValue::Unsigned(49152)),
        ("dport".into(), FieldValue::Unsigned(9000)),
    ])
}

fn draft(catalog: &Catalog) -> PacketDraft {
    let mut draft = PacketDraft::new();

    draft.push_layer(catalog, "ipv4", ip_fields()).unwrap();

    draft.push_layer(catalog, "udp", udp_fields()).unwrap();

    draft.set_payload(catalog, b"Hello".to_vec()).unwrap();

    draft
}

#[test]
fn build_generic_ipv4_udp() {
    let catalog = Catalog::standard().unwrap();

    let result = draft(&catalog)
        .build(&catalog, WirePolicy::default())
        .unwrap();

    assert_eq!(result.protocol, "ipv4");

    assert_eq!(result.bytes.len(), 33);

    assert_eq!(result.bytes[9], 17);

    assert_eq!(&result.bytes[28..], b"Hello");
}

#[test]
fn generic_build_matches_existing_builder() {
    let catalog = Catalog::standard().unwrap();

    let result = draft(&catalog)
        .build(&catalog, WirePolicy::default())
        .unwrap();

    assert_eq!(result.bytes, original(),);
}

#[test]
fn draft_import_roundtrip() {
    let catalog = Catalog::standard().unwrap();

    let original = original();

    let draft = PacketDraft::from_wire(&catalog, "ipv4", &original).unwrap();

    let result = draft.build(&catalog, WirePolicy::default()).unwrap();

    assert_eq!(result.bytes, original,);
}

#[test]
fn payload_replacement_repairs_lengths() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    draft
        .set_payload(&catalog, b"Longer payload".to_vec())
        .unwrap();

    let result = draft.build(&catalog, WirePolicy::default()).unwrap();

    assert_eq!(result.bytes.len(), 42);

    assert_eq!(u16::from_be_bytes([result.bytes[2], result.bytes[3]]), 42,);

    assert_eq!(u16::from_be_bytes([result.bytes[24], result.bytes[25]]), 22,);
}

#[test]
fn remove_and_restore_layer() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    draft.remove_layer(&catalog, 1).unwrap();

    assert_eq!(draft.layers().len(), 1,);

    assert!(draft.build(&catalog, WirePolicy::default()).is_err());

    draft.push_layer(&catalog, "udp", udp_fields()).unwrap();

    assert!(draft.build(&catalog, WirePolicy::default()).is_ok());
}

#[test]
fn replace_layer_is_transactional() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    let result = draft.replace_layer(&catalog, 1, "unknown", Fields::new());

    assert!(result.is_err());

    assert_eq!(draft.layers()[1].protocol.as_str(), "udp",);
}

#[test]
fn unknown_field_is_rejected() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    assert!(
        draft
            .set_field(&catalog, 0, "unknown", FieldValue::Unsigned(1),)
            .is_err()
    );
}

#[test]
fn internal_header_edit_is_rejected() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    assert!(
        draft
            .set_field(&catalog, 0, "_header", FieldValue::Bytes(vec![0]),)
            .is_err()
    );
}

#[test]
fn invalid_field_edits_are_atomic() {
    let catalog = Catalog::standard().unwrap();
    let mut draft = draft(&catalog);
    for (name, value) in [
        ("src", FieldValue::Bytes(vec![1; 3])),
        ("ttl", FieldValue::Unsigned(256)),
        ("ttl", FieldValue::Signed(-1)),
        ("ttl", FieldValue::Text("64".into())),
        ("flags", FieldValue::Unsigned(8)),
    ] {
        assert!(draft.set_field(&catalog, 0, name, value.clone()).is_err());
        let fields = Fields::from([(name.into(), value)]);
        assert!(
            draft
                .replace_layer(&catalog, 0, "IP", fields.clone())
                .is_err()
        );
        assert!(draft.push_layer(&catalog, "ipv4", fields).is_err());
        assert_eq!(draft.layers()[0].fields, ip_fields());
        assert_eq!(draft.layers().len(), 2);
    }
    assert_eq!(
        draft.build(&catalog, WirePolicy::default()).unwrap().bytes,
        original()
    );
}

#[test]
fn layer_limit_is_enforced() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = PacketDraft::new();

    for _ in 0..MAX_DRAFT_LAYERS {
        draft.push_layer(&catalog, "udp", Fields::new()).unwrap();
    }

    assert!(draft.push_layer(&catalog, "udp", Fields::new(),).is_err());
}

#[test]
fn payload_limit_is_enforced() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = PacketDraft::new();

    assert!(
        draft
            .set_payload(&catalog, vec![0; MAX_DRAFT_BYTES + 1],)
            .is_err()
    );

    assert!(draft.payload().is_empty());
}

#[test]
fn empty_draft_cannot_build() {
    let catalog = Catalog::standard().unwrap();

    assert!(
        PacketDraft::new()
            .build(&catalog, WirePolicy::default(),)
            .is_err()
    );
}

#[test]
fn truncated_import_is_rejected() {
    let catalog = Catalog::standard().unwrap();

    let mut bytes = original();

    bytes.pop();

    assert!(PacketDraft::from_wire(&catalog, "ipv4", &bytes,).is_err());
}

#[test]
fn manual_policy_preserves_explicit_ipv4_length() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = draft(&catalog);

    draft
        .set_field(&catalog, 0, "length", FieldValue::Unsigned(33))
        .unwrap();

    draft
        .set_field(&catalog, 0, "protocol", FieldValue::Unsigned(17))
        .unwrap();

    let result = draft.build(&catalog, WirePolicy::manual()).unwrap();

    assert_eq!(u16::from_be_bytes([result.bytes[2], result.bytes[3],]), 33,);
}

#[test]
fn imported_field_edit_is_serialized() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = PacketDraft::from_wire(&catalog, "ipv4", &original()).unwrap();

    draft
        .set_field(&catalog, 0, "ttl", FieldValue::Unsigned(32))
        .unwrap();

    let result = draft.build(&catalog, WirePolicy::default()).unwrap();

    assert_eq!(result.bytes[8], 32);
}
