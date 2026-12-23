use rscapy_packet::{analysis::graph::PacketGraph, payload::Packet};

#[test]
fn empty_and_unaddressed_packets_are_not_invented_endpoints() {
    let empty = PacketGraph::conversations(&[]).unwrap();
    assert!(empty.svg().contains("0 packets / 0 skipped"));
    let ack = Packet::from_bytes("dot11", &[0xd4, 0, 0, 0, 2, 0, 0, 0, 0, 1]).unwrap();
    let graph = PacketGraph::conversations(&[ack]).unwrap();
    assert!(graph.text().contains("1 skipped"));
    assert!(!graph.dot().contains(" -> "));
    assert!(PacketGraph::conversations(&vec![Packet::default(); 33]).is_err());
}

#[test]
fn wifi_data_uses_transmitter_and_receiver() {
    let mut frame = [0; 24];
    frame[0] = 8;
    frame[9] = 1;
    frame[15] = 2;
    let packet = Packet::from_bytes("dot11", &frame).unwrap();
    let graph = PacketGraph::conversations(&[packet]).unwrap();
    assert!(
        graph
            .text()
            .contains("00:00:00:00:00:02 → 00:00:00:00:00:01")
    );
}

#[test]
fn ipv6_loop_and_parallel_flows_are_distinct() {
    let mut frame = [0; 48];
    frame[0] = 0x60;
    frame[5] = 8;
    frame[6] = 17;
    frame[7] = 64;
    frame[23] = 1;
    frame[39] = 1;
    frame[45] = 8;
    let first = Packet::from_bytes("ipv6", &frame).unwrap();
    frame[43] = 42;
    let second = Packet::from_bytes("ipv6", &frame).unwrap();
    let graph = PacketGraph::conversations(&[first, second]).unwrap();
    assert_eq!(graph.dot().matches("n0 -> n0").count(), 2);
    assert!(graph.text().contains("::1 → ::1"));
    assert_eq!(graph.svg().matches("marker-end=").count(), 2);
}

#[test]
fn repeated_headers_have_distinct_nodes_and_bounded_offsets() {
    let mut packet = Packet::from_bytes("udp", &[0, 1, 0, 2, 0, 8, 0, 0]).unwrap();
    let mut second = packet.layers[0].clone();
    second.offset = 8;
    packet.layers.push(second);
    let graph = PacketGraph::layers(&packet).unwrap();
    assert!(graph.dot().contains("n0 -> n1"));
    assert!(graph.svg().contains("#1  udp  |  offset 8"));
    packet.layers[1].offset = usize::MAX;
    assert!(PacketGraph::layers(&packet).is_err());
    packet.layers.resize(129, packet.layers[0].clone());
    assert!(PacketGraph::layers(&packet).is_err());
}

#[test]
fn rarp_request_uses_hardware_not_undefined_protocol_addresses() {
    let bytes = [
        0, 1, 8, 0, 6, 4, 0, 3, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 2, 0, 0, 0, 0, 2, 192, 0, 2, 2,
    ];
    let packet = Packet::from_bytes("rarp", &bytes).unwrap();
    let graph = PacketGraph::conversations(&[packet]).unwrap();
    assert!(
        graph
            .text()
            .contains("02:00:00:00:00:01 → 02:00:00:00:00:02")
    );
    assert!(!graph.text().contains("192.0.2."));
}
