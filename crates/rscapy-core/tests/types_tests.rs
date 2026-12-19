use rscapy_core::types::{
    ByteOrder, DecodeMode, EncodeMode, LinkType, PacketBytes, PacketDirection, ProtocolId,
};

#[test]
fn protocol_id_normalization() {
    let id = ProtocolId::new("IPv4").unwrap();

    assert_eq!(id.as_str(), "ipv4");
}

#[test]
fn protocol_id_rejects_empty_name() {
    assert!(ProtocolId::new("").is_err());
}

#[test]
fn protocol_id_rejects_invalid_name() {
    assert!(ProtocolId::new("invalid protocol").is_err());
}

#[test]
fn protocol_id_supports_extensions() {
    let id = ProtocolId::new("vendor.custom-v1").unwrap();

    assert_eq!(id.as_str(), "vendor.custom-v1");
}

#[test]
fn protocol_id_display() {
    let id = ProtocolId::new("TCP").unwrap();

    assert_eq!(id.to_string(), "tcp");
}

#[test]
fn protocol_id_rejects_excessive_length() {
    assert!(ProtocolId::new("a".repeat(129)).is_err());
}

#[test]
fn byte_order_default() {
    assert_eq!(ByteOrder::default(), ByteOrder::BigEndian);
}

#[test]
fn decode_mode_default() {
    assert_eq!(DecodeMode::default(), DecodeMode::Strict);
}

#[test]
fn encode_mode_default() {
    assert_eq!(EncodeMode::default(), EncodeMode::Automatic);
}

#[test]
fn packet_direction_default() {
    assert_eq!(PacketDirection::default(), PacketDirection::Unknown);
}

#[test]
fn link_type_supports_unknown_values() {
    assert_eq!(LinkType(9999).0, 9999);
}

#[test]
fn shared_packet_storage() {
    let bytes: PacketBytes = vec![1, 2, 3, 4].into();
    let shared = bytes.clone();

    assert!(std::sync::Arc::ptr_eq(&bytes, &shared));
}
