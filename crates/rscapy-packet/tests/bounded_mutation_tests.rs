use rscapy_packet::{
    generic_engine::PacketDraft,
    standard::{catalog::Catalog, construction},
    wire::WirePolicy,
};

#[test]
fn truncated_inputs_do_not_panic() {
    let catalog = Catalog::standard().unwrap();

    let packet = construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        b"Offline regression",
    )
    .unwrap();

    for length in 0..packet.len() {
        let result = PacketDraft::from_wire(&catalog, "ipv4", &packet[..length]);

        assert!(result.is_err());
    }
}

#[test]
fn bounded_field_variations_roundtrip() {
    let catalog = Catalog::standard().unwrap();

    for ttl in [1u8, 16, 32, 64, 128, 255] {
        let mut packet = construction::ipv4_udp(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            49152,
            9000,
            b"Offline regression",
        )
        .unwrap();

        packet[8] = ttl;

        let draft = PacketDraft::from_wire(&catalog, "ipv4", &packet).unwrap();

        let output = draft.build(&catalog, WirePolicy::default()).unwrap();

        assert_eq!(output.bytes[8], ttl,);
    }
}
