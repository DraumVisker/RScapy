use rscapy_fields::value::FieldValue;
use rscapy_packet::analysis::dissection::Dissection;

fn assert_span(d: &Dissection, name: &str, start: usize, bits: usize) {
    let field = d.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(
        (field.bit_offset, field.bit_length),
        (Some(start), Some(bits)),
        "{name}"
    );
}

#[test]
fn synthetic_management_capture() {
    let bodies: [&[u8]; 6] = [
        &[1, 0, 10, 0],
        &[1, 0, 0, 0, 7, 192],
        &[1, 0, 10, 0, 2, 0, 0, 0, 0, 1],
        &[1, 0, 0, 0, 7, 192],
        &[],
        &[8, 7, 6, 5, 4, 3, 2, 1, 100, 0, 1, 0],
    ];
    for (subtype, body) in bodies.into_iter().enumerate() {
        let mut b = vec![
            0, 0, 24, 0, 0x2f, 8, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1, 0x50, 12, 108, 9, 160, 0, 216, 2,
        ];
        b.resize(48, 0);
        b[24] = (subtype as u8) << 4;
        b.extend(body);
        let ie = b.len();
        b.extend([
            0, 3, b'L', b'a', b'b', 1, 2, 130, 132, 3, 1, 1, 120, 86, 52, 18,
        ]);
        let (p, r) = unified::inspect("radiotap", &b).unwrap();
        let d = Dissection::from_report(&b, &r);
        for (key, n) in [
            ("mac_timestamp", 72623859790382856),
            ("ChannelFrequency", 2412),
            ("Channel", 1),
            ("Rate", 12),
            ("Antenna", 2),
            ("BadFCS", 1),
            ("FCS_Present", 1),
            ("fcs", 0x12345678),
            ("channel", 1),
        ] {
            assert_eq!(p.getfieldval(key), Some(FieldValue::Unsigned(n)), "{key}");
        }
        assert_eq!(
            p.getfieldval("dBm_AntSignal"),
            Some(FieldValue::Signed(-40))
        );
        assert_eq!(
            p.getfieldval("SSID"),
            Some(FieldValue::Bytes(b"Lab".to_vec()))
        );
        assert!(p.payload.is_empty());
        assert_eq!(
            p.layers[2].protocol.as_str(),
            [
                "dot11assocreq",
                "dot11assocresp",
                "dot11reassocreq",
                "dot11reassocresp",
                "dot11elt",
                "dot11proberesp"
            ][subtype]
        );
        for (name, start, bits) in [
            ("mac_timestamp", 64, 64),
            ("BadFCS", 129, 1),
            ("Rate", 136, 8),
            ("ChannelFrequency", 144, 16),
            ("dBm_AntSignal", 176, 8),
            ("Antenna", 184, 8),
            ("subtype", 192, 4),
            ("SSID", (ie + 2) * 8, 24),
            ("fcs", (b.len() - 4) * 8, 32),
        ] {
            assert_span(&d, name, start, bits);
        }
        if matches!(subtype, 1 | 3) {
            assert_eq!(p.getfieldval("AID"), Some(FieldValue::Unsigned(7)));
            assert_span(&d, "AID_raw", 52 * 8, 16);
        }
        if subtype == 2 {
            assert!(p.haslayer("Dot11ReassoReq"));
            assert_span(&d, "current_AP", 52 * 8, 48);
        }
        for end in 48..ie {
            assert!(Packet::from_bytes("dot11", &b[24..end]).is_err());
        }
    }
}

#[test]
fn extended_radio_and_opaque_tails() {
    let mut b = vec![
        0, 0, 30, 0, 0, 8, 192, 128, 0, 0, 0, 0, 4, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 8, 0, 1, 2,
        170, 187,
    ];
    b.extend([0xb4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1]);
    let (p, r) = unified::inspect("radiotap", &b).unwrap();
    assert_eq!(p.getfieldval("timestamp"), Some(FieldValue::Unsigned(42)));
    assert_eq!(
        p.getfieldval("notdecoded"),
        Some(FieldValue::Bytes(vec![170, 187]))
    );
    let d = Dissection::from_report(&b, &r);
    assert_span(&d, "timestamp", 128, 64);
    assert_span(&d, "addr2", 320, 48);
    b[2] = 27;
    assert!(Packet::from_bytes("radiotap", &b).is_err());
}

#[test]
fn opaque_data_unknown_elements_and_qos_spans() {
    let mut b = vec![0; 24];
    b[0] = 0x40;
    b.extend([222, 2, 1, 2, 221, 4, 2, 3, 4, 5]);
    let p = Packet::from_bytes("dot11", &b).unwrap();
    assert_eq!(p.getfieldval("info"), Some(FieldValue::Bytes(vec![1, 2])));
    assert_eq!(p.getfieldval("OUI"), Some(FieldValue::Bytes(vec![2, 3, 4])));
    for (fc, flags) in [(8, 0), (0, 64), (0x20, 4), (0x40, 64)] {
        b[0] = fc;
        b[1] = flags;
        assert_eq!(Packet::from_bytes("dot11", &b).unwrap().payload, b[24..]);
    }
    b[0] = 0x88;
    b[1] = 0xc3;
    b.extend([1, 2, 3, 4]);
    let d = Dissection::inspect("dot11", &b);
    assert_span(&d, "protected", 9, 1);
    assert_span(&d, "TID", 244, 4);
    assert_span(&d, "HT_Control", 256, 32);
}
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
