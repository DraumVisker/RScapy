use rscapy_pcap::ngwriter::PcapNgWriter;

#[test]
fn archive_preserves_more_than_display_capacity() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 262144).unwrap();

    for number in 0..2048u32 {
        let bytes = number.to_le_bytes();

        writer
            .packet(interface, u64::from(number), 100, &bytes)
            .unwrap();
    }

    let archive = writer.finish().unwrap();

    let mut offset = 0usize;

    let mut count = 0u32;

    while offset < archive.len() {
        let kind = u32::from_le_bytes(archive[offset..offset + 4].try_into().unwrap());

        let length =
            u32::from_le_bytes(archive[offset + 4..offset + 8].try_into().unwrap()) as usize;

        assert!(length >= 12);

        assert!(offset + length <= archive.len());

        if kind == 6 {
            let captured =
                u32::from_le_bytes(archive[offset + 20..offset + 24].try_into().unwrap());

            let original =
                u32::from_le_bytes(archive[offset + 24..offset + 28].try_into().unwrap());

            assert_eq!(captured, 4);

            assert_eq!(original, 100);

            let payload = u32::from_le_bytes(archive[offset + 28..offset + 32].try_into().unwrap());

            assert_eq!(payload, count);

            count += 1;
        }

        offset += length;
    }

    assert_eq!(count, 2048);

    assert_eq!(offset, archive.len());
}

#[test]
fn malformed_network_content_is_preserved() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 262144).unwrap();

    writer
        .packet(interface, 123456, 100, &[0xff, 0xff, 0xff])
        .unwrap();

    let archive = writer.finish().unwrap();

    assert!(archive.windows(3).any(|value| value == [0xff, 0xff, 0xff]));
}

#[test]
fn empty_captured_payload_is_serializable() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 262144).unwrap();

    assert!(writer.packet(interface, 0, 100, &[],).is_ok());
}
