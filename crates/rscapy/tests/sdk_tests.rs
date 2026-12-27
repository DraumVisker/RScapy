use rscapy::prelude::*;

#[test]
fn offline_sdk_build_and_decode() {
    let ip = LayerStack::new(LayerSpec::Ipv4 {
        source: "192.0.2.1".parse().unwrap(),
        destination: "192.0.2.2".parse().unwrap(),
    })
    .unwrap();

    let udp = LayerStack::new(LayerSpec::Udp {
        source: 49152,
        destination: 9000,
    })
    .unwrap();

    let raw = LayerStack::new(LayerSpec::Raw(b"SDK".to_vec())).unwrap();

    let built = ip
        .compose(&udp)
        .unwrap()
        .compose(&raw)
        .unwrap()
        .build()
        .unwrap();

    let decoded = Catalog::standard()
        .unwrap()
        .decode(&built.protocol, &built.bytes)
        .unwrap();

    assert_eq!(decoded.payload, b"SDK");

    assert_eq!(decoded.layers.len(), 2);
}

struct ExampleTag(ProtocolMetadata);

impl Protocol for ExampleTag {
    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn decode(
        &self,
        data: &[u8],
        _mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;

        let tag = *data.first().ok_or(Error::UnexpectedEof {
            offset: 0,
            expected: 1,
            remaining: 0,
        })?;

        let mut fields = Fields::new();

        fields.insert("tag".into(), FieldValue::Unsigned(u128::from(tag)));

        Ok(DecodedLayer {
            fields,
            consumed: 1,
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        let invalid = || Error::InvalidField {
            field: "tag".into(),
            reason: "Expected byte".into(),
        };

        let Some(FieldValue::Unsigned(tag)) = fields.get("tag") else {
            return Err(invalid());
        };

        let tag = u8::try_from(*tag).map_err(|_| invalid())?;

        limits.check_packet_size(
            payload
                .len()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;

        let mut bytes = vec![tag];

        bytes.extend_from_slice(payload);

        Ok(bytes)
    }
}

fn tag_catalog() -> Catalog {
    let metadata = ProtocolMetadata {
        id: ProtocolId::new("example_tag").unwrap(),
        name: "Example Tag".into(),
        description: "Test extension".into(),

        fields: vec![FieldMetadata {
            name: "tag".into(),
            description: "Tag byte".into(),
            kind: FieldKind::Unsigned,
            bit_width: Some(8),
            required: true,
        }],

        references: Vec::new(),
    };

    let mut catalog = Catalog::standard().unwrap();

    catalog.register(ExampleTag(metadata)).unwrap();
    catalog
}

#[test]
fn binding_inference_roundtrips_without_mutating_the_draft() {
    let mut catalog = tag_catalog();
    catalog.register_alias("local", "example_tag").unwrap();
    catalog
        .bind_layer("local", "tag", 7, "example_tag")
        .unwrap();
    let mut draft = PacketDraft::new();
    draft.push_layer(&catalog, "local", Fields::new()).unwrap();
    draft
        .push_layer(
            &catalog,
            "local",
            Fields::from([("tag".into(), FieldValue::Unsigned(42))]),
        )
        .unwrap();
    draft.set_payload(&catalog, vec![1, 2]).unwrap();
    let wire = draft.build(&catalog, WirePolicy::default()).unwrap();
    assert_eq!(wire.bytes, [7, 42, 1, 2]);
    assert!(draft.layers()[0].fields.is_empty());
    assert!(draft.build(&catalog, WirePolicy::manual()).is_err());
    let packet = catalog.decode("local", &wire.bytes).unwrap();
    assert_eq!(packet.layers.len(), 2);
    assert_eq!(packet.layers[1].offset, 1);
    assert_eq!(packet.payload, [1, 2]);
}

#[test]
fn ambiguous_bindings_need_an_explicit_matching_selector() {
    let mut catalog = tag_catalog();
    for tag in [7, 8] {
        catalog
            .bind_layer("example_tag", "tag", tag, "example_tag")
            .unwrap();
    }
    let mut draft = PacketDraft::new();
    for value in [FieldValue::Auto, FieldValue::Unsigned(42)] {
        draft
            .push_layer(
                &catalog,
                "example_tag",
                Fields::from([("tag".into(), value)]),
            )
            .unwrap();
    }
    let build = |draft: &PacketDraft| draft.build(&catalog, WirePolicy::default());
    assert!(build(&draft).unwrap_err().contains("Ambiguous"));
    draft
        .set_field(&catalog, 0, "tag", FieldValue::Unsigned(5))
        .unwrap();
    assert!(build(&draft).unwrap_err().contains("conflicts"));
    assert_eq!(
        draft.build(&catalog, WirePolicy::manual()).unwrap().bytes,
        [5, 42]
    );
    draft
        .set_field(&catalog, 0, "tag", FieldValue::Unsigned(8))
        .unwrap();
    assert_eq!(build(&draft).unwrap().bytes, [8, 42]);
}

#[test]
fn invalid_bindings_do_not_change_catalog() {
    let mut catalog = tag_catalog();
    for (parent, field, value, child) in [
        ("example_tag", "tag", 256, "udp"),
        ("example_tag", "absent", 1, "udp"),
        ("example_tag", "tag", 1, "absent"),
        ("absent", "tag", 1, "udp"),
        ("ipv4", "src", 1, "udp"),
    ] {
        assert!(catalog.bind_layer(parent, field, value, child).is_err());
    }
    assert!(catalog.bindings.is_empty());
    catalog
        .bind_layer("example_tag", "tag", 255, "udp")
        .unwrap();
    assert!(
        catalog
            .bind_layer("example_tag", "tag", 255, "tcp")
            .is_err()
    );
    assert_eq!(catalog.bindings.len(), 1);
    assert!(Framework::new(catalog).is_ok());
}

fn length_graph(width: u8) -> DependencyGraph {
    let mut graph = DependencyGraph::default();
    graph
        .register(DependencyRule::new("tag", vec![], width, |_, payload| {
            Ok(payload.len() as u128)
        }))
        .unwrap();
    graph
}

#[test]
fn dependency_rules_receive_inner_wire_bytes_and_preserve_explicit_values() {
    let mut catalog = tag_catalog();
    catalog.register_alias("local", "example_tag").unwrap();
    catalog
        .register_dependencies("local", length_graph(8))
        .unwrap();
    catalog.bind_layer("local", "tag", 3, "local").unwrap();
    let mut packet = catalog.decode("local", &[3, 42, 1, 2]).unwrap();
    packet.layers[0].fields.clear();
    let automatic = WirePolicy::default();
    assert_eq!(
        catalog.encode(&packet, automatic).unwrap().bytes(),
        &[3, 42, 1, 2]
    );
    assert!(packet.layers[0].fields.is_empty());
    assert!(catalog.encode(&packet, WirePolicy::manual()).is_err());
    catalog
        .set_field(&mut packet, 1, "tag", FieldValue::Auto)
        .unwrap();
    assert_eq!(
        catalog.encode(&packet, automatic).unwrap().bytes(),
        &[3, 2, 1, 2]
    );
    catalog.limits.max_fields = 1;
    assert!(catalog.encode(&packet, automatic).is_err());
    assert_eq!(packet.layers[1].fields["tag"], FieldValue::Auto);
}

#[test]
fn dependency_errors_are_transactional() {
    let mut catalog = tag_catalog();
    let mut cyclic = DependencyGraph::default();
    for (target, input) in [("sport", "dport"), ("dport", "sport")] {
        cyclic
            .register(DependencyRule::new(
                target,
                vec![input.into()],
                16,
                |_, _| Ok(1),
            ))
            .unwrap();
    }
    assert!(
        catalog
            .register_dependencies("udp", cyclic)
            .unwrap_err()
            .contains("Cyclic")
    );
    assert!(
        catalog
            .register_dependencies("example_tag", length_graph(9))
            .is_err()
    );
    assert!(
        catalog
            .register_dependencies("udp", length_graph(8))
            .is_err()
    );
    catalog
        .register_dependencies("example_tag", length_graph(8))
        .unwrap();
    assert!(
        catalog
            .register_dependencies("example_tag", length_graph(7))
            .is_err()
    );
    let mut draft = PacketDraft::new();
    draft
        .push_layer(&catalog, "example_tag", Fields::new())
        .unwrap();
    draft.set_payload(&catalog, vec![0; 256]).unwrap();
    assert!(
        draft
            .build(&catalog, WirePolicy::default())
            .unwrap_err()
            .contains("overflow")
    );
    assert!(draft.layers()[0].fields.is_empty());
    draft.set_payload(&catalog, vec![0; 255]).unwrap();
    let framework = Framework::new(catalog).unwrap();
    assert_eq!(
        draft
            .build(framework.catalog(), WirePolicy::default())
            .unwrap()
            .bytes[0],
        255
    );
}

#[test]
fn external_protocol_registration_roundtrip() {
    let catalog = tag_catalog();

    assert_eq!(
        catalog
            .protocol_metadata("example_tag")
            .unwrap()
            .fields
            .len(),
        1,
    );

    let mut packet = catalog.decode("example_tag", &[7, 8, 9]).unwrap();
    for invalid in [FieldValue::Unsigned(256), FieldValue::Boolean(true)] {
        assert!(catalog.set_field(&mut packet, 0, "tag", invalid).is_err());
        assert_eq!(packet.getfieldval("tag"), Some(FieldValue::Unsigned(7)));
    }

    catalog
        .set_field(&mut packet, 0, "tag", FieldValue::Unsigned(42))
        .unwrap();

    assert_eq!(
        catalog
            .encode(&packet, WirePolicy::default(),)
            .unwrap()
            .bytes(),
        &[42, 8, 9],
    );
}

#[test]
fn published_layer_spec_remains_exhaustive() {
    fn name(layer: &LayerSpec) -> &'static str {
        match layer {
            LayerSpec::Ethernet {
                source: _,
                destination: _,
            } => "ethernet",
            LayerSpec::Ipv4 {
                source: _,
                destination: _,
            } => "ipv4",
            LayerSpec::Ipv6 {
                source: _,
                destination: _,
            } => "ipv6",
            LayerSpec::Udp {
                source: _,
                destination: _,
            } => "udp",
            LayerSpec::Tcp {
                source: _,
                destination: _,
            } => "tcp",
            LayerSpec::Raw(_) => "raw",
        }
    }

    let layers: fn(&LayerStack) -> &[LayerSpec] = LayerStack::layers;
    let stack = LayerStack::new(LayerSpec::Raw(vec![1, 2])).unwrap();
    let [layer] = layers(&stack) else {
        panic!("expected one layer")
    };
    assert_eq!(name(layer), layer.name());
    assert_eq!(layers(&stack), &[LayerSpec::Raw(vec![1, 2])]);
}
