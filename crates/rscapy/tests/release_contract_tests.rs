use rscapy::prelude::*;

#[test]
fn public_version_matches_package() {
    assert_eq!(rscapy::VERSION, env!("CARGO_PKG_VERSION"));
}

#[test]
fn standard_protocols_are_available() {
    let catalog = Catalog::standard().unwrap();

    for name in ["ethernet", "arp", "ipv4", "ipv6", "tcp", "udp", "dns"] {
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
