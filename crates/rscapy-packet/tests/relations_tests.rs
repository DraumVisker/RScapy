use rscapy_packet::{
    analysis::relations::{afterglow, sequence, timeline},
    payload::Packet,
};

fn udp(src: u8, dst: u8, sport: u16, dport: u16) -> Packet {
    let mut frame = [0; 28];
    frame[0] = 0x45;
    frame[3] = 28;
    frame[8] = 64;
    frame[9] = 17;
    frame[12..16].copy_from_slice(&[192, 0, 2, src]);
    frame[16..20].copy_from_slice(&[192, 0, 2, dst]);
    frame[20..22].copy_from_slice(&sport.to_be_bytes());
    frame[22..24].copy_from_slice(&dport.to_be_bytes());
    frame[25] = 8;
    Packet::from_bytes("ipv4", &frame).unwrap()
}

#[test]
fn chronological_rows_keep_original_indices_lengths_and_ties() {
    let packets = vec![udp(1, 2, 123, 456); 3];
    for view in [timeline, sequence, afterglow] {
        for format in ["text", "svg"] {
            let output = view(&packets, &[91, 42, 63], &[5, -2, -2], format).unwrap();
            let first = output.find("#1  -2 us  (+0 us)  42 B").unwrap();
            let second = output.find("#2  -2 us  (+0 us)  63 B").unwrap();
            let last = output.find("#0  5 us  (+7 us)  91 B").unwrap();
            assert!(first < second && second < last);
        }
    }
}

#[test]
fn sequence_matches_reverse_sockets_not_just_addresses_or_sorted_ports() {
    let packets = [
        udp(2, 1, 456, 123),
        udp(1, 2, 123, 456),
        udp(1, 2, 456, 123),
        udp(1, 2, 124, 456),
    ];
    let text = sequence(&packets, &[28; 4], &[3, 0, 1, 2], "text").unwrap();
    assert!(text.contains("3 sessions"));
    let first = text.split("Session 2").next().unwrap();
    assert!(first.contains("192.0.2.1:123 ↔ 192.0.2.2:456"));
    assert!(first.contains("→ #1"));
    assert!(first.contains("← #0"));
    let svg = sequence(&packets, &[28; 4], &[3, 0, 1, 2], "svg").unwrap();
    assert_eq!(svg.matches("marker-end=").count(), 4);
    assert_eq!(svg.matches("stroke-dasharray=").count(), 6);
}

#[test]
fn afterglow_shares_addresses_within_roles_but_keeps_distinct_events() {
    let packets = [udp(1, 1, 123, 456), udp(1, 2, 123, 456)];
    let render = |format| afterglow(&packets, &[28; 2], &[1, 0], format).unwrap();
    let dot = render("dot");
    assert!(dot.starts_with("digraph"));
    assert_eq!(dot.matches("s0 -> ").count(), 2);
    assert!(dot.contains("e0 -> d0;") && dot.contains("e1 -> d1;"));
    assert_eq!(dot.matches("label=\"192.0.2.1\"").count(), 2);
    assert!(dot.find("#1 ").unwrap() < dot.find("#0 ").unwrap());
    assert_eq!(render("svg").matches("marker-end=").count(), 4);
    assert!(render("text").contains("192.0.2.1 → UDP 123 to 456  |  #1"));
}

#[test]
fn empty_unaddressed_and_private_payloads() {
    let mut packets = [Packet::default(), udp(1, 2, 123, 456)];
    for packet in &mut packets {
        packet.payload = b"private<script>&\"".to_vec();
    }
    for view in [timeline, sequence, afterglow] {
        let empty = view(&[], &[], &[], "svg").unwrap();
        assert!(empty.starts_with("<svg") && empty.ends_with("</svg>"));
        assert!(empty.contains("#282a36"));
        for format in ["text", "svg"] {
            let output = view(&packets, &[20, 48], &[0, 1], format).unwrap();
            assert!(!output.contains("private"));
            assert!(output.contains("#1  1 us"));
        }
    }
    assert!(
        timeline(&packets, &[20, 48], &[0, 1], "text")
            .unwrap()
            .contains("no endpoints")
    );
    for view in [sequence, afterglow] {
        let output = view(&packets[..1], &[20], &[0], "svg").unwrap();
        assert!(output.contains("1 skipped"));
        assert!(!output.contains("marker-end="));
    }
    assert!(
        !afterglow(&packets, &[20, 48], &[0, 1], "dot")
            .unwrap()
            .contains("private")
    );
}

#[test]
fn rejects_mismatched_metadata_excessive_inputs_overflow_and_unknown_formats() {
    let packets = vec![Packet::default(); 33];
    let mut deep = udp(1, 2, 123, 456);
    deep.layers.resize(129, deep.layers[0].clone());
    for view in [timeline, sequence, afterglow] {
        assert!(view(&packets[..32], &[0; 32], &[0; 32], "text").is_ok());
        assert!(view(&packets, &[0; 33], &[0; 33], "text").is_err());
        assert!(view(&packets[..1], &[], &[0], "text").is_err());
        assert!(view(&packets[..1], &[0], &[], "text").is_err());
        assert!(view(&packets[..2], &[0; 2], &[i64::MAX, i64::MIN], "svg").is_err());
        assert!(view(std::slice::from_ref(&deep), &[0], &[0], "text").is_err());
        assert!(view(&[], &[], &[], "html").is_err());
    }
    for view in [timeline, sequence] {
        assert!(view(&[], &[], &[], "dot").is_err());
    }
}
