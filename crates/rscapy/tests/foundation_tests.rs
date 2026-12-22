use rscapy::prelude::*;

#[cfg(feature = "network-io")]
#[test]
fn raw_pipeline_memory_transport() {
    let registry = ProtocolRegistry::new();
    let bindings = LayerBindings::default();
    let limits = ResourceLimits::default();

    let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);

    let data = [1, 2, 3, 4, 5];

    let wire = pipeline.raw(&data).unwrap();

    let mut transport = MemoryBackend::new(1, 16, 1024);

    transport.transmit_frame(wire.bytes()).unwrap();

    let received = transport.next_frame().unwrap().unwrap();

    assert_eq!(received.data, data);
}

#[test]
fn unknown_payload_is_preserved() {
    let registry = ProtocolRegistry::new();
    let bindings = LayerBindings::default();
    let limits = ResourceLimits::default();

    let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);

    let data = [9, 8, 7];

    let packet = pipeline
        .decode(
            ProtocolId::new("unknown").unwrap(),
            &data,
            DecodeMode::Permissive,
        )
        .unwrap();

    assert_eq!(packet.payload, data);
}

#[test]
fn seeded_wire_inputs_respect_catalog_limits_and_layer_bounds() {
    let mut catalog = Catalog::standard().unwrap();
    catalog.limits.max_packet_size = 128;
    catalog.limits.max_payload_size = 128;
    catalog.limits.max_layers = 8;
    catalog.limits.validate().unwrap();

    // Replay the same stream for every registered root, independent of registry order.
    for metadata in catalog.registry.list() {
        let root = metadata.id.as_str();
        let mut state = 0x5253_6361_7079_u64;
        let mut input = [0_u8; 129];
        for case in 0..1024 {
            for chunk in input.chunks_mut(8) {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                chunk.copy_from_slice(&state.to_be_bytes()[..chunk.len()]);
            }
            let len = case % (input.len() + 1);
            let result = catalog.try_decode(root, &input[..len]);
            if len > catalog.limits.max_packet_size {
                assert!(
                    matches!(result, Err(Error::ResourceLimitExceeded { .. })),
                    "{root} case {case}"
                );
            } else if let Ok(packet) = result {
                assert!(
                    packet.layers.len() <= catalog.limits.max_layers,
                    "{root} case {case}"
                );
                assert!(packet.payload.len() <= len, "{root} case {case}");
                for layer in packet.layers {
                    assert!(
                        layer
                            .offset
                            .checked_add(layer.length)
                            .is_some_and(|end| end <= len),
                        "{root} case {case}: {}",
                        layer.protocol
                    );
                }
            }
        }
    }
}

#[test]
fn bounded_header_mutations_and_repeated_values() {
    let catalog = Catalog::standard().unwrap();
    let seed = [
        0x45, 0, 0, 20, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];
    for len in 0..=seed.len() {
        for bit in 0..(len * 8).max(1) {
            let mut input = seed;
            input[bit / 8] ^= 1 << (bit % 8);
            if let Ok(packet) = catalog.try_decode("ipv4", &input[..len]) {
                for layer in packet.layers {
                    assert!(
                        layer
                            .offset
                            .checked_add(layer.length)
                            .is_some_and(|end| end <= len)
                    );
                }
            }
        }
    }

    let mut limits = ResourceLimits::default();
    limits.max_fields = 32;
    limits.max_recursion_depth = 8;
    for width in 0..=40 {
        let mut value = FieldValue::Sequence(vec![FieldValue::Unsigned(1); width]);
        for depth in 0..=12 {
            let packet = Packet {
                layers: vec![Layer {
                    protocol: ProtocolId::new("test").unwrap(),
                    fields: Fields::from([("values".into(), value.clone())]),
                    offset: 0,
                    length: 1,
                }],
                payload: vec![],
            };
            let usage =
                rscapy::packet::resources::validate(&packet, &ResourceLimits::default()).unwrap();
            assert_eq!(usage.nodes, width + depth + 1);
            let expected_depth = depth + 1 + usize::from(width > 0);
            assert_eq!(usage.depth, expected_depth);
            let result = rscapy::packet::resources::validate(&packet, &limits);
            assert_eq!(result.is_ok(), width + depth < 32 && expected_depth <= 8);
            value = FieldValue::Sequence(vec![value]);
        }
    }
}

#[test]
fn repeated_byte_fields_share_the_packet_budget() {
    let mut limits = ResourceLimits::default();
    limits.max_packet_size = 64;
    limits.max_payload_size = 64;
    for size in 0..=64 {
        let layer = Layer {
            protocol: ProtocolId::new("test").unwrap(),
            fields: Fields::from([("data".into(), FieldValue::Bytes(vec![0; size]))]),
            offset: 0,
            length: 0,
        };
        let packet = Packet {
            layers: vec![layer.clone(), layer],
            payload: vec![0; 4],
        };
        let result = rscapy::packet::resources::validate(&packet, &limits);
        let total = 4 + 2 * (4 + size);
        if total <= 64 {
            assert_eq!(result.unwrap().bytes, total);
        } else {
            assert!(matches!(result, Err(Error::ResourceLimitExceeded { .. })));
        }
    }
}

#[test]
fn aggregate_nested_resources() {
    let mut fields = Fields::new();

    fields.insert(
        "values".into(),
        FieldValue::Sequence(vec![FieldValue::Unsigned(1), FieldValue::Unsigned(2)]),
    );

    let packet = Packet {
        layers: vec![Layer {
            protocol: ProtocolId::new("test").unwrap(),
            fields,
            offset: 0,
            length: 1,
        }],
        payload: Vec::new(),
    };

    let usage = rscapy::packet::resources::validate(&packet, &ResourceLimits::default()).unwrap();

    assert_eq!(usage.nodes, 3);
}
