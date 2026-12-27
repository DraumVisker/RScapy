use rscapy_packet::standard::workbench::parse_hex;
use rscapy_pcap::ngwriter::PcapNgWriter;
use rscapy_script::{interactive_runtime::InteractiveRuntime, native_packet::NativePacket};
use std::fs::File;

const HEX: &str = "4500001e000000004011f6cbc0000201c0000202c0002328000a50444869";
const CONTRACT: &str = r#"let q=p.copy(); q.add_payload("!"); raw(q)==hex_bytes("4500001f000000004011f6cac0000201c0000202c0002328000b2f42486921") && q.undo() && raw(q)==wire && raw(p)==wire"#;

#[test]
fn captured_packet_contract_and_short_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload.pcapng");
    let mut writer = PcapNgWriter::new(File::create(&path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    for len in [30, 31] {
        writer
            .packet(link, 1_125_000, len, &parse_hex(HEX).unwrap())
            .unwrap();
    }
    writer.finish().unwrap();
    let mut rt = InteractiveRuntime::with_scapy_views();
    let result = rt.submit(&format!(
        r#"let wire=hex_bytes("{HEX}"); let cap=rdpcap({path:?}); let p=cap[0]; {CONTRACT}"#
    ));
    assert!(result.success, "{}", result.output);
    assert_eq!(result.output.trim(), "true");
    let result = rt.submit(r#"let s=cap[1]; let rejected=false; try { add_payload(s,"!"); } catch { rejected=true; } rejected && raw(s)==wire && !s.undo()"#);
    assert!(result.success, "{}", result.output);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn draft_and_packet_append_binary_and_utf8() {
    let mut rt = InteractiveRuntime::new();
    let result = rt.submit(&format!(r#"
        let p=packet_hex("ipv4","{HEX}"); let d=packet_draft(p);
        add_payload(d,"é"); d.add_payload(hex_bytes("00ff"));
        add_payload(p,hex_bytes("c3a900ff")); p.add_payload("");
        let b=build_wire(d); b==raw(p) && p.slice_bytes(28,6)==hex_bytes("4869c3a900ff") && p.undo() && raw(p)==p.original && p.redo() && raw(p)==b
    "#));
    assert!(result.success, "{}", result.output);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn rejected_draft_growth_is_atomic() {
    let mut rt = InteractiveRuntime::new();
    let result = rt.submit(&format!(r#"
        let d=PacketDraft(); d.add_layer("ipv4", #{{src:ipv4_bytes("192.0.2.1"),dst:ipv4_bytes("192.0.2.2")}});
        d.add_layer("udp", #{{sport:49152,dport:9000}}); d.add_payload("Hi");
        let before=build_wire(d); let rejected=false;
        let text="{}";
        try {{ d.add_payload(text+text); }} catch {{ rejected=true; }}
        rejected && build_wire(d)==before
    "#, "x".repeat(32753)));
    assert!(result.success, "{}", result.output);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn ethernet_padding_and_limits() {
    let prefix = parse_hex("0000000000010000000000020800").unwrap();
    let ip = parse_hex(HEX).unwrap();
    let mut p =
        NativePacket::from_bytes("ethernet", [&prefix[..], &ip, &[0xaa; 16]].concat()).unwrap();
    p.add_payload(b"!").unwrap();
    assert_eq!(&p.bytes()[..14], prefix);
    assert_eq!(&p.bytes()[42..45], b"Hi!");
    assert_eq!(&p.bytes()[45..], &[0xaa; 16]);
    let mut p = NativePacket::from_bytes("ipv4", ip).unwrap();
    p.add_payload(&vec![0; 65535 - 30]).unwrap();
    assert_eq!(p.bytes().len(), 65535);
    assert!(p.add_payload(b"!").is_err());
    assert!(p.undo());
    assert_eq!(p.bytes(), p.original());
}

#[test]
fn invalid_input_cannot_be_completed_by_suffix() {
    for (offset, value) in [(3, 31), (3, 29), (6, 32), (25, 9), (25, 11), (9, 6)] {
        let mut p = NativePacket::from_bytes("ipv4", parse_hex(HEX).unwrap()).unwrap();
        p.replace(offset, 1, &[value]).unwrap();
        let before = p.bytes().to_vec();
        assert!(p.add_payload(&[0x50; 32]).is_err());
        assert_eq!(p.bytes(), before);
        assert!(p.undo());
        assert_eq!(p.bytes(), p.original());
    }
}
