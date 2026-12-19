use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};
use rscapy_packet::decoder::decode;
use rscapy_packet::encoder::encode;
use rscapy_packet::payload::Packet;
use rscapy_registry::discovery::ProtocolRegistry;

#[test]
fn unknown_protocol_permissive() {
    let registry = ProtocolRegistry::new();

    let packet = decode(
        &registry,
        ProtocolId::new("unknown").unwrap(),
        &[1, 2, 3],
        DecodeMode::Permissive,
        &ResourceLimits::default(),
    )
    .unwrap();

    assert!(packet.layers.is_empty());
    assert_eq!(packet.payload, vec![1, 2, 3]);
}

#[test]
fn unknown_protocol_strict() {
    let registry = ProtocolRegistry::new();

    assert!(
        decode(
            &registry,
            ProtocolId::new("unknown").unwrap(),
            &[1, 2, 3],
            DecodeMode::Strict,
            &ResourceLimits::default(),
        )
        .is_err()
    );
}

#[test]
fn raw_packet_roundtrip() {
    let registry = ProtocolRegistry::new();

    let packet = Packet {
        layers: Vec::new(),
        payload: vec![1, 2, 3, 4],
    };

    let encoded = encode(&registry, &packet, &ResourceLimits::default()).unwrap();

    assert_eq!(encoded, vec![1, 2, 3, 4]);
}
