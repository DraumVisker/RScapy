use rscapy_io::{
    response::udp_flow,
    transmit::{ipv4::prepare_ipv4, validated::WireKind},
};

#[test]
fn short_buffers_are_rejected_without_panics() {
    let bytes = [0; 40];

    for size in 0..20 {
        assert!(prepare_ipv4(&bytes[..size]).is_err());
    }

    for size in 0..40 {
        assert!(udp_flow(WireKind::Ipv6, &bytes[..size],).is_err());
    }
}

#[test]
fn malformed_headers_are_processed_without_panics() {
    let mut bytes = [0; 48];

    for value in 0..=u8::MAX {
        bytes[0] = value;
        bytes[9] = value;
        bytes[6] = value;

        let _ = prepare_ipv4(&bytes);

        let _ = udp_flow(WireKind::Ipv4, &bytes);

        let _ = udp_flow(WireKind::Ipv6, &bytes);
    }
}
