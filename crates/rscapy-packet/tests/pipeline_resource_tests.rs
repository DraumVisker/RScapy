use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::metadata::ProtocolMetadata;
use rscapy_core::types::{DecodeMode, ProtocolId};
use rscapy_fields::value::{FieldValue, Fields};
use rscapy_packet::{pipeline::PacketPipeline, resources};
use rscapy_registry::binding::LayerBindings;
use rscapy_registry::discovery::ProtocolRegistry;
use rscapy_registry::protocol::{DecodedLayer, Protocol};

struct Probe(ProtocolMetadata);

impl Protocol for Probe {
    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn decode(&self, data: &[u8], _: DecodeMode, _: &ResourceLimits) -> Result<DecodedLayer> {
        assert_ne!(data[0], 255, "continued after exceeding the budget");
        let nested =
            FieldValue::Structure(Fields::from([("b".into(), FieldValue::Bytes(vec![1, 2]))]));
        Ok(DecodedLayer {
            fields: Fields::from([(
                "a".into(),
                FieldValue::Sequence(vec![nested, FieldValue::Text("hi".into())]),
            )]),
            consumed: 1,
            next: (data[0] == 1).then(|| self.0.id.clone()),
        })
    }

    fn encode(&self, _: &Fields, _: &[u8], _: &ResourceLimits) -> Result<Vec<u8>> {
        unreachable!()
    }
}

fn decode(
    data: &[u8],
    mode: DecodeMode,
    limits: &ResourceLimits,
) -> Result<rscapy_packet::payload::Packet> {
    let id = ProtocolId::new("probe")?;
    let mut registry = ProtocolRegistry::new();
    registry.register(Probe(ProtocolMetadata {
        id: id.clone(),
        name: "Probe".into(),
        description: "Resource accounting fixture".into(),
        references: vec![],
        fields: vec![],
    }))?;
    PacketPipeline::new(&registry, &LayerBindings::default(), limits).decode(id, data, mode)
}

#[test]
fn nested_limits_stop_before_next_decoder() {
    for mode in [DecodeMode::Strict, DecodeMode::Permissive] {
        let mut limits = ResourceLimits::default();
        limits.max_fields = 7;
        assert!(matches!(
            decode(&[1, 1, 255], mode, &limits),
            Err(Error::ResourceLimitExceeded { resource, limit: 7, actual: 8 }) if resource == "fields"
        ));

        let mut limits = ResourceLimits::default();
        limits.max_recursion_depth = 2;
        assert!(matches!(
            decode(&[1, 255], mode, &limits),
            Err(Error::ResourceLimitExceeded { resource, limit: 2, actual: 3 }) if resource == "recursion_depth"
        ));

        let mut limits = ResourceLimits::default();
        limits.max_packet_size = 11;
        limits.max_payload_size = 11;
        assert!(matches!(
            decode(&[1, 1, 255], mode, &limits),
            Err(Error::ResourceLimitExceeded { resource, limit: 11, actual: 12 }) if resource == "packet_size"
        ));
    }
}

#[test]
fn collection_items_accumulate_across_layers() {
    let mut limits = ResourceLimits::default();
    limits.max_collection_items = 5;
    assert!(matches!(
        decode(&[1, 1, 255], DecodeMode::Strict, &limits),
        Err(Error::ResourceLimitExceeded { resource, actual: 6, .. }) if resource == "collection_items"
    ));
    let packet = decode(&[1, 0], DecodeMode::Strict, &ResourceLimits::default()).unwrap();
    assert!(resources::validate(&packet, &limits).is_err());
}

#[test]
fn exact_limits_accept_payload_and_reject_one_more_byte() {
    let mut limits = ResourceLimits::default();
    limits.max_fields = 8;
    limits.max_collection_items = 6;
    limits.max_recursion_depth = 3;
    limits.max_packet_size = 13;
    limits.max_payload_size = 13;
    let packet = decode(&[1, 0, 42], DecodeMode::Strict, &limits).unwrap();
    assert_eq!(packet.payload, [42]);
    let usage = resources::validate(&packet, &limits).unwrap();
    assert_eq!((usage.nodes, usage.bytes, usage.depth), (8, 13, 3));
    assert!(matches!(
        decode(&[1, 0, 42, 43], DecodeMode::Strict, &limits),
        Err(Error::ResourceLimitExceeded { resource, actual: 14, .. }) if resource == "packet_size"
    ));
}
