use std::sync::Arc;

use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::metadata::{FieldKind, FieldMetadata, ProtocolMetadata};
use rscapy_core::types::{DecodeMode, ProtocolId};
use rscapy_fields::value::Fields;
use rscapy_registry::binding::{BindingKey, LayerBindings};
use rscapy_registry::discovery::ProtocolRegistry;
use rscapy_registry::protocol::{DecodedLayer, PROTOCOL_CONTRACT_VERSION, Protocol};

struct TestProtocol(ProtocolMetadata);

impl Protocol for TestProtocol {
    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn decode(&self, _: &[u8], _: DecodeMode, _: &ResourceLimits) -> Result<DecodedLayer> {
        unreachable!()
    }

    fn encode(&self, _: &Fields, _: &[u8], _: &ResourceLimits) -> Result<Vec<u8>> {
        unreachable!()
    }
}

fn protocol(id: &ProtocolId, fields: Vec<FieldMetadata>) -> TestProtocol {
    TestProtocol(ProtocolMetadata {
        id: id.clone(),
        name: id.to_string(),
        description: String::new(),
        fields,
        references: vec![],
    })
}

fn field(name: &str, kind: FieldKind, bit_width: Option<usize>) -> FieldMetadata {
    FieldMetadata {
        name: name.into(),
        description: String::new(),
        kind,
        bit_width,
        required: false,
    }
}

struct VersionedProtocol(TestProtocol, u32);

impl Protocol for VersionedProtocol {
    fn contract_version(&self) -> u32 {
        self.1
    }

    fn metadata(&self) -> &ProtocolMetadata {
        self.0.metadata()
    }

    fn decode(&self, _: &[u8], _: DecodeMode, _: &ResourceLimits) -> Result<DecodedLayer> {
        unreachable!()
    }

    fn encode(&self, _: &Fields, _: &[u8], _: &ResourceLimits) -> Result<Vec<u8>> {
        unreachable!()
    }
}

#[test]
fn contract_version_dispatches_on_trait_objects_and_requires_an_exact_match() {
    assert_eq!(PROTOCOL_CONTRACT_VERSION, 1);
    let mut registry = ProtocolRegistry::new();
    let id = ProtocolId::new("versioned").unwrap();
    for version in [0, 2, u32::MAX] {
        let candidate = VersionedProtocol(protocol(&id, vec![]), version);
        let object: &dyn Protocol = &candidate;
        assert_eq!(object.contract_version(), version);
        assert!(matches!(
            registry.register(candidate),
            Err(Error::InvalidConfiguration { .. })
        ));
        assert!(registry.is_empty());
    }
    registry.register(protocol(&id, vec![])).unwrap();
    assert_eq!(registry.get(&id).unwrap().contract_version(), 1);
}

#[test]
fn invalid_names_fail_metadata_validation_and_registration() {
    let mut registry = ProtocolRegistry::new();
    let id = ProtocolId::new("names").unwrap();
    for name in ["", "   ", "a\nb", "a\tb", "a\0b", "a\x1bb", "a\u{85}b"] {
        let mut display = protocol(&id, vec![]);
        display.0.name = name.into();
        let fields = protocol(&id, vec![field(name, FieldKind::Text, None)]);
        for candidate in [display, fields] {
            assert!(matches!(
                candidate.metadata().validate(),
                Err(Error::InvalidConfiguration { .. })
            ));
            assert!(matches!(
                registry.register(candidate),
                Err(Error::InvalidConfiguration { .. })
            ));
            assert!(registry.is_empty());
        }
    }
    let mut valid = protocol(&id, vec![field("étiquette", FieldKind::Text, None)]);
    valid.0.name = "Example (v1)".into();
    valid.metadata().validate().unwrap();
    registry.register(valid).unwrap();
}

#[test]
fn failed_registration_preserves_existing_protocol_and_allows_retry() {
    let mut registry = ProtocolRegistry::new();
    let existing = ProtocolId::new("existing").unwrap();
    let candidate = ProtocolId::new("candidate").unwrap();
    registry.register(protocol(&existing, vec![])).unwrap();
    let original = registry.get(&existing).unwrap();
    let snapshot = registry.clone();

    assert!(matches!(
        registry.register(protocol(&existing, vec![])),
        Err(Error::InvalidConfiguration { .. })
    ));
    for invalid in [
        field("", FieldKind::Text, None),
        field(" \t", FieldKind::Bytes, None),
        field("type", FieldKind::Text, None),
        field("payload", FieldKind::Bytes, Some(0)),
        field("value", FieldKind::Unsigned, Some(0)),
        field("value", FieldKind::Unsigned, Some(129)),
        field("value", FieldKind::Signed, Some(129)),
        field("flags", FieldKind::Flags, Some(129)),
        field("code", FieldKind::Enumeration, Some(129)),
        field("enabled", FieldKind::Boolean, Some(2)),
    ] {
        let fields = vec![field("type", FieldKind::Unsigned, Some(8)), invalid];
        assert!(matches!(
            registry.register(protocol(&candidate, fields)),
            Err(Error::InvalidConfiguration { .. })
        ));
        assert_eq!(registry.len(), 1);
        assert!(!registry.contains(&candidate));
        assert!(Arc::ptr_eq(&original, &registry.get(&existing).unwrap()));
    }

    registry
        .register(protocol(
            &candidate,
            vec![
                field("type", FieldKind::Unsigned, Some(128)),
                field("offset", FieldKind::Signed, Some(128)),
                field("enabled", FieldKind::Boolean, Some(1)),
                field("payload", FieldKind::Bytes, Some(256)),
                field("label", FieldKind::Text, None),
            ],
        ))
        .unwrap();
    assert!(registry.contains(&candidate));
    assert!(!snapshot.contains(&candidate));
    assert!(Arc::ptr_eq(&original, &snapshot.get(&existing).unwrap()));
}

#[test]
fn metadata_validation_observes_signed_ranges_and_fixed_widths() {
    use rscapy_fields::value::FieldValue::*;
    use rscapy_registry::schema::validate_edit;
    let p = protocol(
        &ProtocolId::new("custom").unwrap(),
        vec![
            field("signed", FieldKind::Signed, Some(8)),
            field("wide", FieldKind::Unsigned, Some(128)),
            field("bytes", FieldKind::Bytes, Some(16)),
            field("label", FieldKind::Text, Some(16)),
            field("flags", FieldKind::Flags, Some(3)),
            field("enabled", FieldKind::Boolean, Some(1)),
            field("list", FieldKind::Sequence, None),
            field("map", FieldKind::Structure, None),
        ],
    );
    for (name, valid, invalid) in [
        ("signed", Signed(-128), Signed(-129)),
        ("signed", Signed(127), Signed(128)),
        ("wide", Unsigned(u128::MAX), Signed(1)),
        ("bytes", Bytes(vec![0; 2]), Bytes(vec![0; 3])),
        ("label", Text("é".into()), Text("éa".into())),
        ("flags", Unsigned(7), Unsigned(8)),
        ("enabled", Boolean(true), Unsigned(1)),
        ("list", Sequence(vec![]), Boolean(false)),
        ("map", Structure(Fields::new()), Null),
    ] {
        assert!(validate_edit(p.metadata(), name, &valid).is_ok());
        assert!(validate_edit(p.metadata(), name, &Auto).is_ok());
        assert!(validate_edit(p.metadata(), name, &invalid).is_err());
    }
}

#[test]
fn checked_binding_rejects_reuse_while_bind_replaces() {
    let mut bindings = LayerBindings::default();
    let key = BindingKey {
        parent: ProtocolId::new("parent").unwrap(),
        field: "type".into(),
        value: 42,
    };
    let first = ProtocolId::new("first").unwrap();
    let second = ProtocolId::new("second").unwrap();
    bindings.try_bind(key.clone(), first.clone()).unwrap();
    let snapshot = bindings.clone();
    for target in [&first, &second] {
        assert!(matches!(
            bindings.try_bind(key.clone(), target.clone()),
            Err(Error::InvalidConfiguration { .. })
        ));
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings.resolve(&key), Some(&first));
    }
    assert_eq!(
        bindings.bind(key.clone(), second.clone()),
        Some(first.clone())
    );
    assert_eq!(bindings.resolve(&key), Some(&second));
    assert_eq!(snapshot.resolve(&key), Some(&first));
}
