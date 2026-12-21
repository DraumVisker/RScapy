use rscapy::prelude::*;

// Scapy 2.8.0: bytes(IP(src="192.0.2.1", dst="192.0.2.2") /
//                    UDP(sport=49152, dport=9000) / Raw(b"Hi"))
const SCAPY_DATAGRAM: &[u8] = &[
    0x45, 0, 0, 30, 0, 1, 0, 0, 64, 17, 0xf6, 0xca, 192, 0, 2, 1, 192, 0, 2, 2, 0xc0, 0, 0x23,
    0x28, 0, 10, 0x50, 0x44, b'H', b'i',
];

#[test]
fn show2_resolves_only_automatic_fields_without_committing() {
    let mut packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    packet.layers[0]
        .fields
        .insert("length".into(), FieldValue::Auto);
    packet.layers[0]
        .fields
        .insert("checksum".into(), FieldValue::Auto);
    let preview = packet.show2().unwrap();
    assert!(preview.contains("length: 30 (0x1e)"), "{preview}");
    assert!(preview.contains("0xf6ca"), "{preview}");
    assert_eq!(packet.getfieldval("len"), Some(FieldValue::Auto));
    assert_eq!(packet.getfieldval("chksum"), Some(FieldValue::Auto));
    packet.layers[0]
        .fields
        .insert("checksum".into(), FieldValue::Unsigned(0x1234));
    assert!(packet.show2().unwrap().contains("0x1234"));
    assert!(Packet::default().show2().is_err());
}

#[test]
fn scapy_2_8_sprintf_vectors() {
    let packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    for (template, expected) in [
        ("%IP.src% -> %IP.dst%", "192.0.2.1 -> 192.0.2.2"),
        ("%IP.ttl% %IP.proto% %r,IP.proto%", "64 udp 17"),
        (
            "%IP.len% %UDP.len% %IP.chksum% %UDP.chksum%",
            "30 10 0xf6ca 0x5044",
        ),
        ("%IP:1.ttl% %IP:2.ttl%", "64 ??"),
        ("%ttl% %dport% %Raw.load%", "64 9000 b'Hi'"),
        ("{IP:%IP.src%{UDP::%r,UDP.sport%}}", "192.0.2.1:49152"),
        ("{!TCP:no tcp}{TCP:ignored}{!UDP:ignored}", "no tcp"),
        ("%TCP.dport% %IP.missing%", "?? ??"),
        (
            "%04xr,UDP.dport% %03xr,IP.proto% %04dr,IP.ttl%",
            "2328 011 0064",
        ),
        ("%-15s,IP.src%", "192.0.2.1      "),
        ("%% %( %)", "% { }"),
        ("مبدأ: %IP.src%", "مبدأ: 192.0.2.1"),
    ] {
        assert_eq!(packet.sprintf(template).unwrap(), expected, "{template}");
    }
}

#[test]
fn sprintf_rejects_malformed_and_oversized_templates() {
    let mut packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    for template in [
        "%IP.ttl",
        "{IP:open",
        "}",
        "{IP}",
        "%IP:x.src%",
        "%999999s,IP.src%",
        "%💡,ttl%",
        "%xr,IP.src%",
    ] {
        assert!(packet.sprintf(template).is_err(), "{template}");
    }
    assert!(packet.sprintf(&"x".repeat(8193)).is_err());
    assert!(
        packet
            .sprintf(&format!("{}{}", "{IP:".repeat(17), "}".repeat(17)))
            .is_err()
    );
    assert!(packet.sprintf(&"%1024s,IP.src%".repeat(65)).is_err());
    packet.payload = vec![0; 16384];
    assert!(packet.sprintf("%Raw.load%").is_err());
    assert_eq!(packet.sprintf("{TCP:%Raw.load%}").unwrap(), "");
}

#[test]
fn aliases_do_not_duplicate_fields_or_change_wire_names() {
    let packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    let ip = packet.firstlayer().unwrap();
    assert_eq!(ip.field("chksum"), ip.field("checksum"));
    assert_eq!(packet.getfieldval("proto"), Some(FieldValue::Unsigned(17)));
    assert!(!ip.fields.contains_key("chksum"));
    assert_eq!(ip.field("len").unwrap(), &FieldValue::Unsigned(30));
    assert_eq!(
        packet.layers[1].getfieldval("len"),
        Some(&FieldValue::Unsigned(10))
    );
}

#[test]
fn layer_neighbors_respect_virtual_raw_and_packet_boundaries() {
    let mut packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    assert_eq!(packet.payload_of(0), packet.getlayer("UDP"));
    assert_eq!(packet.payload_of(1), packet.getlayer("Raw"));
    assert_eq!(packet.underlayer(2), packet.getlayer("UDP"));
    assert_eq!(packet.underlayer(1), packet.firstlayer());
    assert!(packet.underlayer(0).is_none());
    assert!(packet.payload_of(2).is_none());
    assert!(packet.payload_of(usize::MAX).is_none());
    assert!(packet.underlayer(3).is_none());
    packet.payload.clear();
    assert!(packet.underlayer(2).is_none());
    assert!(packet.payload_of(1).is_none());
}

#[test]
fn native_scapy_layer_queries_preserve_header_storage() {
    let packet = Packet::from_bytes("IP", SCAPY_DATAGRAM).unwrap();
    assert_eq!(packet.layers.len(), 2);
    assert_eq!(packet.payload, b"Hi");
    assert_eq!(packet.layers().collect::<Vec<_>>(), ["ipv4", "udp", "raw"]);
    assert!(packet.haslayer("IP") && packet.haslayer("UDP") && packet.haslayer("Raw"));
    assert_eq!(packet.firstlayer().unwrap().protocol, "ipv4");
    assert_eq!(packet.getlayer("UDP").unwrap().index, 1);
    assert!(packet.getlayer("TCP").is_none());
    assert_eq!(
        packet.getfieldval("dport"),
        Some(FieldValue::Unsigned(9000))
    );
    assert_eq!(
        packet.getfieldval("load"),
        Some(FieldValue::Bytes(b"Hi".to_vec()))
    );
    let raw = packet.lastlayer().unwrap();
    assert_eq!(raw.protocol, "raw");
    assert_eq!((raw.index, raw.offset, raw.length), (2, 28, 2));
    assert_eq!(packet.layer_at(2), Some(raw));
    assert!(packet.layer_at(3).is_none());
}

#[test]
fn native_layer_lookup_is_ordered_and_keeps_private_fields_hidden() {
    let mut packet = Packet::default();
    assert!(packet.firstlayer().is_none() && packet.lastlayer().is_none());
    for id in [5, 10] {
        packet.layers.push(Layer {
            protocol: ProtocolId::new("vlan").unwrap(),
            fields: Fields::from([
                ("vlan".into(), FieldValue::Unsigned(id)),
                ("_internal".into(), FieldValue::Unsigned(1)),
            ]),
            offset: packet.layers.len() * 4,
            length: 4,
        });
    }
    assert_eq!(packet.getfieldval("vlan"), Some(FieldValue::Unsigned(5)));
    let inner = packet.getlayer_nth("Dot1Q", 1).unwrap();
    assert_eq!(inner.field("vlan").unwrap(), &FieldValue::Unsigned(10));
    assert_eq!(packet.lastlayer(), Some(inner));
    assert!(packet.getlayer_nth("vlan", 2).is_none());
    assert!(!packet.haslayer("Raw"));
    assert!(packet.getfieldval("_internal").is_none());
    assert_eq!(
        packet.sprintf("%Dot1Q:2.vlan% %Dot1Q._internal%").unwrap(),
        "10 ??"
    );
}

#[test]
fn developer_can_build_generic_offline_packet() {
    let catalog = Catalog::standard().unwrap();

    let mut draft = PacketDraft::new();

    let fields = Fields::from([
        ("src".into(), FieldValue::Bytes(vec![192, 0, 2, 1])),
        ("dst".into(), FieldValue::Bytes(vec![192, 0, 2, 2])),
    ]);

    draft.push_layer(&catalog, "ipv4", fields).unwrap();

    draft
        .push_layer(
            &catalog,
            "udp",
            Fields::from([
                ("sport".into(), FieldValue::Unsigned(49152)),
                ("dport".into(), FieldValue::Unsigned(9000)),
            ]),
        )
        .unwrap();

    draft.set_payload(&catalog, b"SDK".to_vec()).unwrap();

    let output = draft.build(&catalog, WirePolicy::default()).unwrap();

    assert_eq!(output.bytes.len(), 31,);

    assert_eq!(&output.bytes[28..], b"SDK",);
}
