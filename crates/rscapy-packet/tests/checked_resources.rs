use rscapy_core::error::Error;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::ProtocolId;
use rscapy_fields::value::{FieldValue, Fields};
use rscapy_packet::{layer::Layer, payload::Packet, resources};

#[test]
fn byte_error_includes_payload_and_previous_layers() {
    let layer = |size| Layer {
        protocol: ProtocolId::new("probe").unwrap(),
        fields: Fields::from([("x".into(), FieldValue::Bytes(vec![0; size]))]),
        offset: 0,
        length: 0,
    };
    let packet = Packet {
        layers: vec![layer(1), layer(5)],
        payload: vec![0; 3],
    };
    let mut limits = ResourceLimits::default();
    limits.max_payload_size = 3;
    limits.max_packet_size = 9;
    assert_eq!(
        resources::validate(&packet, &limits),
        Err(Error::ResourceLimitExceeded {
            resource: "packet_size".into(),
            limit: 9,
            actual: 11,
        })
    );
    limits.max_packet_size = 11;
    assert_eq!(resources::validate(&packet, &limits).unwrap().bytes, 11);
}
