use rscapy_pcap::ngwriter::PcapNgWriter;

#[test]
fn section_header() {
    let writer = PcapNgWriter::new(Vec::new()).unwrap();

    let data = writer.finish().unwrap();

    assert_eq!(&data[..4], &[0x0a, 0x0d, 0x0d, 0x0a],);

    assert_eq!(data.len(), 28);
}

#[test]
fn writes_packet() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 65535).unwrap();

    writer.packet(interface, 123456, 3, &[1, 2, 3]).unwrap();

    let data = writer.finish().unwrap();

    assert_eq!(data.len(), 84);
    assert_eq!(&data[28..32], &[1, 0, 0, 0]);
    assert_eq!(&data[48..52], &[6, 0, 0, 0]);
}

#[test]
fn rejects_unknown_interface() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    assert!(writer.packet(0, 0, 1, &[1]).is_err());
}

#[test]
fn rejects_invalid_lengths() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 65535).unwrap();

    assert!(writer.packet(interface, 0, 1, &[1, 2]).is_err());
}

#[test]
fn all_blocks_have_matching_lengths() {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();

    let interface = writer.add_interface(1, 65535).unwrap();

    writer.packet(interface, 0, 5, &[1, 2, 3, 4, 5]).unwrap();

    let data = writer.finish().unwrap();

    let mut offset = 0;

    while offset < data.len() {
        let length = u32::from_le_bytes(data[offset + 4..offset + 8].try_into().unwrap()) as usize;

        let tail = offset + length - 4;

        assert_eq!(&data[offset + 4..offset + 8], &data[tail..tail + 4],);

        assert!(length.is_multiple_of(4));

        offset += length;
    }

    assert_eq!(offset, data.len());
}
