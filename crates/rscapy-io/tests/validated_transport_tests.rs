use rscapy_io::{
    backend::CaptureBackend,
    interface::validate_interface_name,
    memory::MemoryBackend,
    transmit::validated::{WireKind, preview, transmit_one, validate},
};

fn ipv4() -> Vec<u8> {
    let mut bytes = vec![0; 20];

    bytes[0] = 0x45;
    bytes[3] = 20;

    bytes
}

#[test]
fn validate_ipv4_wire() {
    assert!(validate(WireKind::Ipv4, &ipv4()).is_ok());
}

#[test]
fn reject_truncated_ipv4() {
    assert!(validate(WireKind::Ipv4, &[0x45]).is_err());
}

#[test]
fn reject_ipv4_length_mismatch() {
    let mut bytes = ipv4();

    bytes[3] = 40;

    assert!(validate(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn reject_wrong_ip_version() {
    let mut bytes = ipv4();

    bytes[0] = 0x65;

    assert!(validate(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn reject_invalid_ipv4_ihl() {
    let mut bytes = ipv4();

    bytes[0] = 0x41;

    assert!(validate(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn validate_ipv6_wire() {
    let mut bytes = vec![0; 40];

    bytes[0] = 0x60;

    assert!(validate(WireKind::Ipv6, &bytes).is_ok());
}

#[test]
fn reject_ipv6_length_mismatch() {
    let mut bytes = vec![0; 40];

    bytes[0] = 0x60;
    bytes[5] = 8;

    assert!(validate(WireKind::Ipv6, &bytes).is_err());
}

#[test]
fn reject_short_ethernet() {
    assert!(validate(WireKind::Ethernet, &[0; 13]).is_err());
}

#[test]
fn preview_sends_no_packets() {
    let report = preview(WireKind::Ipv4, &ipv4()).unwrap();

    assert_eq!(report.packets, 0);
    assert_eq!(report.bytes, 20);
}

#[test]
fn validated_memory_transport_preserves_bytes() {
    let mut backend = MemoryBackend::new(101, 1, 1024);

    let data = ipv4();

    transmit_one(&mut backend, WireKind::Ipv4, &data).unwrap();

    let frame = backend.next_frame().unwrap().unwrap();

    assert_eq!(frame.data, data);
    assert_eq!(frame.link_type, 101);
}

#[test]
fn invalid_packet_never_reaches_backend() {
    let mut backend = MemoryBackend::new(101, 1, 1024);

    assert!(transmit_one(&mut backend, WireKind::Ipv4, &[0],).is_err());

    assert_eq!(backend.queued_packets(), 0);
}

#[test]
fn unknown_protocol_rejected() {
    assert!(WireKind::from_protocol("unknown").is_err());
}

#[test]
fn interface_traversal_rejected() {
    assert!(validate_interface_name("../../etc").is_err());
}

#[test]
fn pseudo_interface_rejected() {
    assert!(validate_interface_name("any").is_err());
}

#[test]
fn concrete_interface_name() {
    assert!(validate_interface_name("eth0").is_ok());
}
