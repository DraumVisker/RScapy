use rscapy_packet::standard::{
    advanced_builder::{self, ChecksumMode, Network, UdpConfig},
    ipv6_extensions,
    layer_engine::{ExtensionType, insert_empty_extension, remove_extension},
    lifecycle::PacketDocument,
    unified,
};

fn packet() -> Vec<u8> {
    let source = "2001:db8::1".parse().unwrap();

    let destination = "2001:db8::2".parse().unwrap();

    let udp = advanced_builder::udp(
        Network::Ipv6 {
            source,
            destination,
        },
        UdpConfig {
            source_port: 49152,
            destination_port: 9000,
            checksum: ChecksumMode::Automatic,
        },
        &[1, 2, 3, 4],
    )
    .unwrap();

    advanced_builder::ipv6(source, destination, 17, 64, &udp).unwrap()
}

#[test]
fn destination_insertion() {
    let original = packet();

    let result = insert_empty_extension(&original, ExtensionType::Destination).unwrap();

    assert_eq!(result[6], 60);
    assert_eq!(result[40], 17);

    assert_eq!(result.len(), original.len() + 8,);

    assert_eq!(&result[48..], &original[40..],);
}

#[test]
fn hop_insertion() {
    let result = insert_empty_extension(&packet(), ExtensionType::HopByHop).unwrap();

    assert_eq!(result[6], 0);
    assert_eq!(result[40], 17);
}

#[test]
fn insertion_updates_length() {
    let result = insert_empty_extension(&packet(), ExtensionType::Destination).unwrap();

    assert_eq!(
        usize::from(u16::from_be_bytes([result[4], result[5],])),
        result.len() - 40,
    );
}

#[test]
fn insert_remove_roundtrip() {
    let original = packet();

    let result = insert_empty_extension(&original, ExtensionType::Destination).unwrap();

    assert_eq!(remove_extension(&result, 0).unwrap(), original,);
}

#[test]
fn hop_insert_remove_roundtrip() {
    let original = packet();

    let result = insert_empty_extension(&original, ExtensionType::HopByHop).unwrap();

    assert_eq!(remove_extension(&result, 0).unwrap(), original,);
}

#[test]
fn two_header_chain() {
    let result = insert_empty_extension(&packet(), ExtensionType::Destination).unwrap();

    let result = insert_empty_extension(&result, ExtensionType::HopByHop).unwrap();

    assert_eq!(result[6], 0);
    assert_eq!(result[40], 60);
    assert_eq!(result[48], 17);

    let chain = ipv6_extensions::parse(&result).unwrap();

    assert_eq!(chain.headers.len(), 2);
    assert_eq!(chain.upper_offset, 56);
}

#[test]
fn remove_first_header() {
    let original = insert_empty_extension(&packet(), ExtensionType::Destination).unwrap();

    let result = insert_empty_extension(&original, ExtensionType::HopByHop).unwrap();

    assert_eq!(remove_extension(&result, 0).unwrap(), original,);
}

#[test]
fn remove_second_header() {
    let original = insert_empty_extension(&packet(), ExtensionType::HopByHop).unwrap();

    let result = insert_empty_extension(&original, ExtensionType::Destination).unwrap();

    assert_eq!(remove_extension(&result, 1).unwrap(), original,);
}

#[test]
fn duplicate_extension_rejected() {
    let result = insert_empty_extension(&packet(), ExtensionType::Destination).unwrap();

    assert!(insert_empty_extension(&result, ExtensionType::Destination,).is_err());
}

#[test]
fn invalid_index_rejected() {
    assert!(remove_extension(&packet(), 9,).is_err());
}

#[test]
fn truncated_ipv6_rejected() {
    assert!(insert_empty_extension(&[0x60; 20], ExtensionType::HopByHop,).is_err());
}

#[test]
fn trailing_bytes_rejected() {
    let mut p = packet();

    p.push(0xaa);

    assert!(insert_empty_extension(&p, ExtensionType::Destination,).is_err());
}

#[test]
fn fragmentation_rejected() {
    let mut p = packet();

    p[6] = 44;

    p.splice(40..40, [17, 0, 0, 1, 0, 0, 0, 1]);

    let length = u16::try_from(p.len() - 40).unwrap();

    p[4..6].copy_from_slice(&length.to_be_bytes());

    assert!(insert_empty_extension(&p, ExtensionType::Destination,).is_err());
}

#[test]
fn routing_header_rejected() {
    let mut p = packet();

    p[6] = 43;

    p.splice(40..40, [17, 0, 99, 0, 0, 0, 0, 0]);

    let length = u16::try_from(p.len() - 40).unwrap();

    p[4..6].copy_from_slice(&length.to_be_bytes());

    assert!(insert_empty_extension(&p, ExtensionType::Destination,).is_err());
}

#[test]
fn checksum_after_insertion() {
    let result = insert_empty_extension(&packet(), ExtensionType::Destination).unwrap();

    let (_, report) = unified::inspect("ipv6", &result).unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "TRANSPORT_CHECKSUM_VALID" })
    );
}

#[test]
fn document_undo_after_insertion() {
    let original = packet();

    let mut doc = PacketDocument::new(original.clone(), 65535).unwrap();

    doc.insert_ipv6_extension(ExtensionType::Destination)
        .unwrap();

    assert!(doc.is_modified());
    assert!(doc.undo());

    assert_eq!(doc.bytes(), original,);
}

#[test]
fn document_redo_after_removal() {
    let original = packet();

    let extended = insert_empty_extension(&original, ExtensionType::Destination).unwrap();

    let mut doc = PacketDocument::new(extended.clone(), 65535).unwrap();

    doc.remove_ipv6_extension(0).unwrap();

    assert_eq!(doc.bytes(), original);

    assert!(doc.undo());
    assert_eq!(doc.bytes(), extended);

    assert!(doc.redo());
    assert_eq!(doc.bytes(), original);
}

#[test]
fn failed_document_edit_is_atomic() {
    let original = packet();

    let mut doc = PacketDocument::new(original.clone(), 65535).unwrap();

    assert!(doc.remove_ipv6_extension(9).is_err());

    assert_eq!(doc.bytes(), original);
    assert!(!doc.undo());
}

#[test]
fn empty_ipv6_packet_roundtrip() {
    let mut original = vec![0; 40];

    original[0] = 0x60;
    original[6] = 59;
    original[7] = 64;

    let result = insert_empty_extension(&original, ExtensionType::Destination).unwrap();

    assert_eq!(remove_extension(&result, 0).unwrap(), original,);
}

#[test]
fn unsupported_transport_rejected() {
    let mut p = packet();

    p[6] = 50;

    assert!(insert_empty_extension(&p, ExtensionType::Destination,).is_err());
}
