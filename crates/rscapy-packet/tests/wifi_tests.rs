use rscapy_fields::value::FieldValue;
use rscapy_packet::{
    payload::Packet,
    standard::{catalog::Catalog, selection, unified, workbench},
};

fn beacon() -> Vec<u8> {
    let mut bytes = vec![0; 36];
    bytes[0] = 0x80;
    bytes[32] = 100;
    bytes.extend_from_slice(&[0, 0, 221, 2, 1, 2]);
    bytes
}

#[test]
fn beacon_offsets_and_information_elements() {
    let bytes = beacon();
    let p = Packet::from_bytes("Dot11", &bytes).unwrap();
    assert_eq!(
        p.layers().collect::<Vec<_>>(),
        ["dot11", "dot11beacon", "dot11elt", "dot11elt"]
    );
    assert_eq!(
        p.getfieldval("beacon_interval"),
        Some(FieldValue::Unsigned(100))
    );
    let element = p.getlayer_nth("Dot11Elt", 1).unwrap();
    assert_eq!(element.offset, 38);
    assert_eq!(
        element.field("info").unwrap(),
        &FieldValue::Bytes(vec![1, 2])
    );
    assert!(p.show2().is_err());
    assert!(
        workbench::inspect("dot11", &bytes)
            .unwrap()
            .contains("Dot11Beacon")
    );
    assert!(selection::field("dot11", &bytes, 1, "beacon_interval").is_ok());
}

#[test]
fn radiotap_alignment_and_fcs_exclusion() {
    // Extended bitmap, flags, one alignment byte, channel and signed antenna signal.
    let mut bytes = vec![
        0, 0, 19, 0, 0x2a, 0, 0, 0x80, 0, 0, 0, 0, 0x10, 0, 0x6c, 0x09, 0, 0, 0xd8,
    ];
    bytes.extend(beacon());
    bytes.extend([0x78, 0x56, 0x34, 0x12]);
    let (p, report) = unified::inspect("radiotap", &bytes).unwrap();
    assert_eq!(
        p.getfieldval("ChannelFrequency"),
        Some(FieldValue::Unsigned(2412))
    );
    assert_eq!(
        p.getfieldval("dBm_AntSignal"),
        Some(FieldValue::Signed(-40))
    );
    assert_eq!(p.getfieldval("fcs"), Some(FieldValue::Unsigned(0x12345678)));
    assert_eq!(p.layers[1].offset, 19);
    assert_eq!(report.captured_length, bytes.len());
    assert_eq!(p.layers.len(), 5);
    assert!(p.payload.is_empty());
}

#[test]
fn protected_payloads_are_not_dissected() {
    let mut data = beacon();
    data[1] = 0x40;
    let p = Packet::from_bytes("Dot11", &data).unwrap();
    assert_eq!(p.layers.len(), 1);
    assert_eq!(p.payload, data[24..]);
    data[0] = 0x88;
    data[1] = 0xc3;
    data[30] = 5;
    let p = Packet::from_bytes("Dot11", &data).unwrap();
    assert_eq!(p.getfieldval("TID"), Some(FieldValue::Unsigned(5)));
    assert_eq!(p.layers[1].length, 6);
    assert_eq!(p.payload, data[36..]);
}

#[test]
fn control_and_probe_response_headers() {
    let mut ack = [0; 10];
    ack[0] = 0xd4;
    let p = Packet::from_bytes("dot11", &ack).unwrap();
    assert!(p.getfieldval("addr2").is_none());
    assert!(Packet::from_bytes("dot11", &ack[..9]).is_err());
    let mut response = beacon();
    response[0] = 0x50;
    assert!(
        Packet::from_bytes("dot11", &response)
            .unwrap()
            .haslayer("Dot11ProbeResp")
    );
}

#[test]
fn truncated_or_excessive_layers_return_errors() {
    let data = beacon();
    let mut catalog = Catalog::standard().unwrap();
    for len in 0..36 {
        assert!(catalog.decode("dot11", &data[..len]).is_err(), "len={len}");
    }
    assert!(catalog.decode("dot11", &data[..41]).is_err());
    assert!(
        catalog
            .decode("radiotap", &[0, 0, 8, 0, 0, 0, 0, 128])
            .is_err()
    );
    assert!(
        catalog
            .decode("radiotap", &[0, 0, 9, 0, 2, 0, 0, 0, 16])
            .is_err()
    );
    catalog.limits.max_layers = 3;
    assert!(catalog.decode("dot11", &data).is_err());
}
