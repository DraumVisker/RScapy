use rscapy_packet::standard::ipv6_extensions::{ExtensionKind, parse};

fn packet(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 40];

    data[0] = 0x60;

    data[4..6].copy_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());

    data[6] = next;

    data[7] = 64;

    data.extend_from_slice(payload);

    data
}

#[test]
fn no_extensions() {
    let p = packet(17, &[0; 8]);

    let c = parse(&p).unwrap();

    assert!(c.headers.is_empty());

    assert_eq!(c.upper_offset, 40,);

    assert_eq!(c.upper_protocol, 17,);
}

#[test]
fn hop_by_hop() {
    let c = parse(&packet(0, &[59, 0, 0, 0, 0, 0, 0, 0])).unwrap();

    assert_eq!(c.headers[0].kind, ExtensionKind::HopByHop,);

    assert_eq!(c.upper_offset, 48,);
}

#[test]
fn destination() {
    let c = parse(&packet(60, &[59, 0, 0, 0, 0, 0, 0, 0])).unwrap();

    assert_eq!(c.headers[0].kind, ExtensionKind::Destination,);
}

#[test]
fn routing() {
    let c = parse(&packet(43, &[59, 0, 99, 0, 0, 0, 0, 0])).unwrap();

    assert_eq!(c.headers[0].routing_type, Some(99),);

    assert_eq!(c.headers[0].segments_left, Some(0),);
}

#[test]
fn chain() {
    let p = packet(
        0,
        &[
            43, 0, 0, 0, 0, 0, 0, 0, 60, 0, 99, 0, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2,
            0, 8, 0, 0,
        ],
    );

    let c = parse(&p).unwrap();

    assert_eq!(c.headers.len(), 3,);

    assert_eq!(c.upper_offset, 64,);

    assert_eq!(c.upper_payload(&p).unwrap().len(), 8,);
}

#[test]
fn atomic_fragment() {
    let c = parse(&packet(44, &[59, 0, 0, 0, 0x12, 0x34, 0x56, 0x78])).unwrap();

    assert!(!c.requires_reassembly);

    assert_eq!(c.headers[0].fragment.unwrap().identification, 0x12345678,);
}

#[test]
fn first_fragment() {
    let p = packet(44, &[17, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 2, 0, 8, 0, 0]);

    let c = parse(&p).unwrap();

    assert!(c.requires_reassembly);

    assert!(c.upper_payload(&p).is_err());
}

#[test]
fn non_initial_fragment() {
    let c = parse(&packet(
        44,
        &[17, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    ))
    .unwrap();

    assert!(c.requires_reassembly);

    assert_eq!(c.headers[0].fragment.unwrap().offset_bytes(), 16,);
}

#[test]
fn duplicate_fragment() {
    assert!(
        parse(&packet(
            44,
            &[44, 0, 0, 0, 0, 0, 0, 1, 59, 0, 0, 0, 0, 0, 0, 2,],
        ))
        .is_err()
    );
}

#[test]
fn truncated_base() {
    assert!(parse(&[0; 39]).is_err());
}

#[test]
fn invalid_version() {
    let mut p = packet(59, &[]);

    p[0] = 0x40;

    assert!(parse(&p).is_err());
}

#[test]
fn truncated_extension() {
    assert!(parse(&packet(60, &[59, 4, 0, 0, 0, 0, 0, 0],)).is_err());
}

#[test]
fn malformed_option() {
    assert!(parse(&packet(60, &[59, 0, 1, 10, 0, 0, 0, 0],)).is_err());
}

#[test]
fn hop_by_hop_order() {
    assert!(
        parse(&packet(
            60,
            &[0, 0, 0, 0, 0, 0, 0, 0, 59, 0, 0, 0, 0, 0, 0, 0,],
        ))
        .is_err()
    );
}

#[test]
fn extension_limit() {
    let payload = [60, 0, 0, 0, 0, 0, 0, 0].repeat(33);

    assert!(parse(&packet(60, &payload,)).is_err());
}

#[test]
fn trailing_bytes() {
    let mut p = packet(17, &[0; 8]);

    p.extend_from_slice(&[0xaa; 12]);

    let c = parse(&p).unwrap();

    assert_eq!(c.trailing_bytes, 12,);

    assert_eq!(c.upper_payload(&p).unwrap().len(), 8,);
}

#[test]
fn no_next() {
    let p = packet(59, &[]);

    let c = parse(&p).unwrap();

    assert!(c.upper_payload(&p).unwrap().is_empty());
}

#[test]
fn declared_length() {
    let mut p = packet(17, &[0; 8]);

    p[5] = 16;

    assert!(parse(&p).is_err());
}

#[test]
fn unsupported_jumbo() {
    assert!(parse(&packet(0, &[],)).is_err());
}

#[test]
fn unknown_option() {
    let c = parse(&packet(60, &[59, 0, 0x22, 2, 0xab, 0xcd, 0, 0])).unwrap();

    let option = &c.headers[0].options[0];

    assert_eq!(option.code, 0x22,);

    assert_eq!(option.offset, 42,);

    assert_eq!(option.data, vec![0xab, 0xcd],);
}
