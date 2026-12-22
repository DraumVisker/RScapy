use rscapy::prelude::*;

fn codec() -> FixedProtocol {
    FixedProtocol::new(ProtocolMetadata {
        id: ProtocolId::new("sample_fixed").unwrap(),
        name: "Sample fixed header".into(),
        description: "Synthetic extension".into(),
        references: vec![],
        fields: [
            ("kind", FieldKind::Unsigned, 3),
            ("enabled", FieldKind::Boolean, 1),
            ("size", FieldKind::Unsigned, 4),
        ]
        .into_iter()
        .map(|(name, kind, width)| FieldMetadata {
            name: name.into(),
            kind,
            bit_width: Some(width),
            required: true,
            description: name.into(),
        })
        .collect(),
    })
    .unwrap()
}
fn graph() -> DependencyGraph {
    let mut graph = DependencyGraph::default();
    graph
        .register(DependencyRule::new("size", vec![], 4, |_, inner| {
            Ok(inner.len() as u128)
        }))
        .unwrap();
    graph
}
fn extension() -> ProtocolExtension<FixedProtocol> {
    ProtocolExtension::new(codec())
        .alias("demo")
        .link_type(147)
        .layer("udp", "dport", 9000)
        .udp(None, Some(9001))
        .dependencies(graph())
}
#[test]
fn builtin_declarations() {
    let c = Catalog::standard().unwrap();
    for meta in c.registry.list() {
        let flags = c.protocol_info(meta.id.as_str()).unwrap().capabilities;
        assert!(
            flags.encoding.is_some() && flags.field_spans.is_some(),
            "{}",
            meta.id
        );
    }
    assert_eq!(c.protocol_info("IP").unwrap().metadata.id.as_str(), "ipv4");
    assert_eq!(
        c.protocol_info("dot11").unwrap().capabilities.encoding,
        Some(false)
    );
}
#[test]
fn atomic_install_and_profile_restore() {
    let mut c = Catalog::standard().unwrap();
    let mut snapshot = c.clone();
    c.install(extension()).unwrap();
    let info = c.protocol_info("demo").unwrap();
    assert_eq!(info.link_types, [147]);
    assert_eq!(info.dependency_count, 1);
    assert!(info.describe().contains("Selector: udp.dport = 9000"));
    assert_eq!(info.udp[0].destination, Some(9001));
    let text = c.export_profile().unwrap();
    assert!(snapshot.apply_profile(&text).is_err());
    assert!(snapshot.protocol_info("demo").is_err());
    snapshot.try_register(codec()).unwrap();
    snapshot.apply_profile(&text).unwrap();
    assert_eq!(snapshot.export_profile().unwrap(), text);
    assert_eq!(snapshot.protocol_info("demo").unwrap().dependency_count, 0);
}
#[test]
fn late_errors_publish_nothing() {
    let mut c = Catalog::standard().unwrap();
    let before = c.export_profile().unwrap();
    for bad in [
        extension().alias("IP"),
        extension().link_type(147),
        extension().layer("udp", "missing", 2),
        extension().dependencies(graph()),
    ] {
        assert!(c.install(bad).is_err());
        assert!(c.protocol_info("sample_fixed").is_err());
        assert_eq!(c.export_profile().unwrap(), before);
    }
}
#[test]
fn packed_inspection_and_automatic_size() {
    let mut c = Catalog::standard().unwrap();
    c.install(extension()).unwrap();
    let bytes = [0xba, 42];
    assert!(c.try_decode("demo", &[]).is_err());
    let mut packet = c.try_decode("demo", &bytes).unwrap();
    let report = inspect(&packet, bytes.len(), &c.registry, &c.limits).unwrap();
    // 0xba = 101 | 1 | 1010, independent of the encoder's layout calculations.
    for (name, offset, width) in [("kind", 0, 3), ("enabled", 3, 1), ("size", 4, 4)] {
        let span = report.field(0, name).unwrap().span.as_ref().unwrap();
        assert_eq!(
            (span.bit_offset, span.bit_length),
            (offset, width),
            "{name}"
        );
    }
    assert_eq!(packet.getfieldval("kind"), Some(FieldValue::Unsigned(5)));
    assert_eq!(packet.getfieldval("size"), Some(FieldValue::Unsigned(10)));
    assert_eq!(
        c.try_encode(&packet, WirePolicy::default())
            .unwrap()
            .bytes(),
        bytes
    );
    c.set_field(&mut packet, 0, "size", FieldValue::Auto)
        .unwrap();
    assert_eq!(
        c.try_encode(&packet, WirePolicy::default())
            .unwrap()
            .bytes(),
        [0xb1, 42]
    );
}
