use rscapy_packet::standard::workbench;

const ARP: &str = concat!(
    "ffffffffffff0200000000010806",
    "0001080006040001",
    "020000000001c000020a",
    "000000000000c0000201",
);

#[test]
fn readable_arp_addresses() {
    let bytes = workbench::parse_hex(ARP).unwrap();
    let text = workbench::inspect("ethernet", &bytes).unwrap();

    assert!(text.contains("192.0.2.10"));
    assert!(text.contains("192.0.2.1"));
    assert!(text.contains("Request (1)"));
    assert!(text.contains("ARP (0x0806)"));
}

#[test]
fn internal_header_hidden() {
    let bytes = workbench::parse_hex(ARP).unwrap();
    let text = workbench::inspect("ethernet", &bytes).unwrap();

    assert!(!text.contains("_header"));
}

#[test]
fn physical_field_order() {
    let bytes = workbench::parse_hex(ARP).unwrap();
    let text = workbench::inspect("ethernet", &bytes).unwrap();

    assert!(text.find("Destination").unwrap() < text.find("Source").unwrap());
}

#[test]
fn hex_parser_accepts_spaces() {
    assert_eq!(workbench::parse_hex("01 02 03").unwrap(), vec![1, 2, 3],);
}

#[test]
fn hex_parser_accepts_colons() {
    assert_eq!(workbench::parse_hex("01:02:ff").unwrap(), vec![1, 2, 255],);
}

#[test]
fn hex_parser_rejects_bad_data() {
    assert!(workbench::parse_hex("xyz").is_err());
    assert!(workbench::parse_hex("123").is_err());
}

#[test]
fn inspect_truncated_packet() {
    assert!(workbench::inspect("ethernet", &[0; 5]).is_err());
}

#[test]
fn hex_parser_accepts_hyphens() {
    assert_eq!(workbench::parse_hex("01-02-ff").unwrap(), vec![1, 2, 255],);
}
