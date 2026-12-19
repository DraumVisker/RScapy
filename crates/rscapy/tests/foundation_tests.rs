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
