use rscapy_core::error::Error;
use rscapy_core::limits::ResourceLimits;

#[test]
fn default_limits_are_valid() {
    assert!(ResourceLimits::default().validate().is_ok());
}

#[test]
fn packet_size_within_limit() {
    let limits = ResourceLimits::default();

    assert!(limits.check_packet_size(1500).is_ok());
}

#[test]
fn packet_size_at_limit() {
    let limits = ResourceLimits::default();

    assert!(limits.check_packet_size(limits.max_packet_size).is_ok());
}

#[test]
fn packet_size_exceeds_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_packet_size = 100;
    limits.max_payload_size = 100;

    assert_eq!(
        limits.check_packet_size(101),
        Err(Error::ResourceLimitExceeded {
            resource: "packet_size".into(),
            limit: 100,
            actual: 101,
        })
    );
}

#[test]
fn payload_size_limit() {
    let limits = ResourceLimits::default();

    assert!(
        limits
            .check_payload_size(limits.max_payload_size + 1)
            .is_err()
    );
}

#[test]
fn layer_limit() {
    let limits = ResourceLimits::default();

    assert!(limits.check_layers(limits.max_layers + 1).is_err());
}

#[test]
fn field_limit() {
    let limits = ResourceLimits::default();

    assert!(limits.check_fields(limits.max_fields + 1).is_err());
}

#[test]
fn recursion_limit() {
    let limits = ResourceLimits::default();

    assert!(
        limits
            .check_recursion_depth(limits.max_recursion_depth + 1)
            .is_err()
    );
}

#[test]
fn collection_limit() {
    let limits = ResourceLimits::default();

    assert!(
        limits
            .check_collection_items(limits.max_collection_items + 1)
            .is_err()
    );
}

#[test]
fn capture_packet_limit() {
    let limits = ResourceLimits::default();

    assert!(
        limits
            .check_capture_packets(limits.max_capture_packets + 1)
            .is_err()
    );
}

#[test]
fn capture_memory_limit() {
    let limits = ResourceLimits::default();

    assert!(
        limits
            .check_capture_bytes(limits.max_capture_bytes + 1)
            .is_err()
    );
}

#[test]
fn zero_limit_is_invalid() {
    let mut limits = ResourceLimits::default();

    limits.max_layers = 0;

    assert!(limits.validate().is_err());
}

#[test]
fn payload_limit_cannot_exceed_packet_limit() {
    let mut limits = ResourceLimits::default();

    limits.max_payload_size = limits.max_packet_size + 1;

    assert!(limits.validate().is_err());
}
