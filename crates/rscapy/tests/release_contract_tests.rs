use rscapy::prelude::*;

#[test]
fn public_version_matches_package() {
    assert_eq!(rscapy::VERSION, env!("CARGO_PKG_VERSION"));
}

#[test]
fn standard_protocols_are_available() {
    let catalog = Catalog::standard().unwrap();

    for name in [
        "ethernet", "arp", "rarp", "ipv4", "ipv6", "tcp", "udp", "dns",
    ] {
        assert!(
            catalog.protocol_metadata(name).is_ok(),
            "Missing protocol: {name}"
        );
    }
}

#[test]
fn offline_byte_edit_contract() {
    let original = [1, 2, 3];

    let edited = ByteEdit::insert(1, vec![4]).apply(&original).unwrap();

    assert_eq!(edited, vec![1, 4, 2, 3]);

    assert_eq!(original, [1, 2, 3]);
}

#[test]
fn offline_slice_contract() {
    let bytes = [1, 2, 3, 4];

    assert_eq!(packet_slice(&bytes, 1, 2).unwrap(), &[2, 3]);
}

#[test]
fn empty_packet_draft_is_rejected() {
    let catalog = Catalog::standard().unwrap();

    assert!(
        PacketDraft::new()
            .build(&catalog, WirePolicy::default(),)
            .is_err()
    );
}

#[test]
fn public_resource_limits_exist() {
    assert_eq!(MAX_PACKET_BYTES, 65535);

    assert_eq!(MAX_DRAFT_LAYERS, 32);

    assert_eq!(MAX_DRAFT_BYTES, 65535);
}

#[test]
fn rarp_draft_infers_ethernet_and_vlan_types() {
    let catalog = Catalog::standard().unwrap();
    for tagged in [false, true] {
        let mut draft = PacketDraft::new();
        draft
            .push_layer(&catalog, "ethernet", Fields::new())
            .unwrap();
        if tagged {
            draft.push_layer(&catalog, "vlan", Fields::new()).unwrap();
        }
        let mac = FieldValue::Bytes(vec![2, 0, 0, 0, 0, 1]);
        draft
            .push_layer(
                &catalog,
                "rarp",
                Fields::from([("sha".into(), mac.clone()), ("tha".into(), mac)]),
            )
            .unwrap();
        let bytes = draft.build(&catalog, WirePolicy::default()).unwrap().bytes;
        let start = if tagged { 18 } else { 14 };
        assert_eq!(
            &bytes[start - 2..start + 8],
            &[0x80, 0x35, 0, 1, 8, 0, 6, 4, 0, 3]
        );
        assert_eq!(&bytes[start + 18..start + 24], &[2, 0, 0, 0, 0, 1]);
    }
}
