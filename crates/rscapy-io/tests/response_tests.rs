use rscapy_io::{
    response::{matches_response, udp_flow},
    transmit::validated::WireKind,
};

fn ipv4(reverse: bool) -> Vec<u8> {
    let mut bytes = vec![0; 28];

    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = 64;
    bytes[9] = 17;

    let first = [192, 0, 2, 1];
    let second = [192, 0, 2, 2];

    let (source, destination, sport, dport) = if reverse {
        (second, first, 9000_u16, 49152_u16)
    } else {
        (first, second, 49152_u16, 9000_u16)
    };

    bytes[12..16].copy_from_slice(&source);
    bytes[16..20].copy_from_slice(&destination);
    bytes[20..22].copy_from_slice(&sport.to_be_bytes());
    bytes[22..24].copy_from_slice(&dport.to_be_bytes());
    bytes[24..26].copy_from_slice(&8_u16.to_be_bytes());

    bytes
}

#[test]
fn reverse_udp_flow_matches() {
    assert!(matches_response(WireKind::Ipv4, &ipv4(false), WireKind::Ipv4, &ipv4(true),).unwrap());
}

#[test]
fn same_direction_does_not_match() {
    assert!(
        !matches_response(WireKind::Ipv4, &ipv4(false), WireKind::Ipv4, &ipv4(false),).unwrap()
    );
}

#[test]
fn incorrect_address_does_not_match() {
    let mut response = ipv4(true);

    response[15] = 3;

    assert!(!matches_response(WireKind::Ipv4, &ipv4(false), WireKind::Ipv4, &response,).unwrap());
}

#[test]
fn incorrect_port_does_not_match() {
    let mut response = ipv4(true);

    response[21] = 42;

    assert!(!matches_response(WireKind::Ipv4, &ipv4(false), WireKind::Ipv4, &response,).unwrap());
}

#[test]
fn fragmented_packet_rejected() {
    let mut bytes = ipv4(false);

    bytes[6] = 0x20;

    assert!(udp_flow(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn truncated_packet_rejected() {
    assert!(udp_flow(WireKind::Ipv4, &[0x45, 0],).is_err());
}

#[test]
fn udp_length_mismatch_rejected() {
    let mut bytes = ipv4(false);

    bytes[25] = 20;

    assert!(udp_flow(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn tcp_packet_rejected() {
    let mut bytes = ipv4(false);

    bytes[9] = 6;

    assert!(udp_flow(WireKind::Ipv4, &bytes).is_err());
}

#[test]
fn ethernet_matching_not_assumed() {
    assert!(udp_flow(WireKind::Ethernet, &[0; 14],).is_err());
}

#[test]
fn ipv6_udp_flow_matches() {
    let mut request = vec![0; 48];

    request[0] = 0x60;
    request[5] = 8;
    request[6] = 17;
    request[8] = 0x20;
    request[9] = 1;
    request[23] = 1;
    request[24] = 0x20;
    request[25] = 1;
    request[39] = 2;

    request[40..42].copy_from_slice(&49152_u16.to_be_bytes());

    request[42..44].copy_from_slice(&9000_u16.to_be_bytes());

    request[44..46].copy_from_slice(&8_u16.to_be_bytes());

    let mut response = request.clone();

    response[8..24].copy_from_slice(&request[24..40]);

    response[24..40].copy_from_slice(&request[8..24]);

    response[40..42].copy_from_slice(&request[42..44]);

    response[42..44].copy_from_slice(&request[40..42]);

    assert!(matches_response(WireKind::Ipv6, &request, WireKind::Ipv6, &response,).unwrap());
}
