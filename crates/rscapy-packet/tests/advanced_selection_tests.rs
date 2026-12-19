use rscapy_packet::standard::{boundary, selection, workbench};

const ARP: &str = concat!(
    "ffffffffffff0200000000010806",
    "0001080006040001",
    "020000000001c000020a",
    "000000000000c0000201",
);

fn ip() -> Vec<u8> {
    let mut packet = vec![0; 20];

    packet[0] = 0x45;
    packet[3] = 20;
    packet[8] = 64;

    packet
}

#[test]
fn exact_ipv4_boundary() {
    let packet = ip();

    let bounds = boundary::locate("ipv4", &packet).unwrap().unwrap();

    assert_eq!(bounds.captured_end, 20);
    assert_eq!(bounds.trailing_bytes, 0);
    assert!(!bounds.truncated);
}

#[test]
fn ipv4_padding() {
    let mut packet = ip();

    packet.extend_from_slice(&[0; 12]);

    let bounds = boundary::locate("ipv4", &packet).unwrap().unwrap();

    assert_eq!(bounds.trailing_bytes, 12);
    assert_eq!(bounds.captured_end, 20);
}

#[test]
fn ipv4_truncation() {
    let mut packet = ip();

    packet[3] = 40;

    let bounds = boundary::locate("ipv4", &packet).unwrap().unwrap();

    assert!(bounds.truncated);
}

#[test]
fn ethernet_padding() {
    let mut packet = vec![0; 14];

    packet[12] = 8;
    packet.extend_from_slice(&ip());
    packet.extend_from_slice(&[0; 12]);

    let bounds = boundary::locate("ethernet", &packet).unwrap().unwrap();

    assert_eq!(bounds.network_offset, 14);
    assert_eq!(bounds.trailing_bytes, 12);
}

#[test]
fn invalid_ipv4_total_length() {
    let mut packet = ip();

    packet[3] = 10;

    assert!(boundary::locate("ipv4", &packet).is_err());
}

#[test]
fn truncated_ethernet() {
    assert!(boundary::locate("ethernet", &[0; 5]).is_err());
}

#[test]
fn byte_highlight() {
    let text = selection::highlight(&[0x12, 0x34, 0x56], 8, 8).unwrap();

    assert!(text.contains("[34]"));
}

#[test]
fn partial_bit_highlight() {
    let text = selection::highlight(&[0x12, 0x34], 4, 8).unwrap();

    assert!(text.contains("[12][34]"));
}

#[test]
fn invalid_bit_range() {
    assert!(selection::highlight(&[0], 4, 8).is_err());
}

#[test]
fn empty_field_range() {
    assert!(selection::highlight(&[0], 0, 0).is_err());
}

#[test]
fn bit_range_overflow() {
    assert!(selection::highlight(&[0], usize::MAX, 1,).is_err());
}

#[test]
fn arp_operation_highlight() {
    let packet = workbench::parse_hex(ARP).unwrap();

    let text = selection::field("ethernet", &packet, 1, "operation").unwrap();

    assert!(text.contains("[00][01]"));
}

#[test]
fn unknown_field() {
    let packet = workbench::parse_hex(ARP).unwrap();

    assert!(selection::field("ethernet", &packet, 1, "nonexistent",).is_err());
}

#[test]
fn trailing_byte_finding() {
    let mut packet = ip();

    packet.extend_from_slice(&[0; 12]);

    let report = selection::report("ipv4", &packet).unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "TRAILING_BYTES" })
    );
}
