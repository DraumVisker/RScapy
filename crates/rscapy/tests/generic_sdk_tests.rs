use rscapy::prelude::*;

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
