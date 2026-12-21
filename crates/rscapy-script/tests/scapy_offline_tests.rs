use rscapy_script::{
    api_inventory, evaluator::ScriptEngine, interactive_runtime::InteractiveRuntime,
};

const SETUP: &str = r#"
    let stack = IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hi");
    let pkt = stack.build();
    let other = pkt.copy();
    other.set(0, "ttl", 10);
    let items = PacketList([pkt, other]);
"#;

fn check(expression: &str) {
    let value = ScriptEngine::new()
        .eval(&format!("{SETUP} {expression}"))
        .unwrap();
    assert!(value.as_bool().unwrap(), "{expression}");
}

#[test]
fn show2_keeps_original_bytes_and_redo_history() {
    check(
        r#"
        let before = raw(pkt);
        pkt.setfieldval(0, "ttl", 10);
        let undone = pkt.undo();
        let preview = pkt.show2();
        let intact = raw(pkt) == before && preview == show2(stack);
        undone && intact && pkt.redo() && pkt.getfieldval("ttl") == 10
    "#,
    );
    assert!(api_inventory::user_help_topic("show2").is_ok());
}

#[test]
fn sprintf_in_scripts_is_discoverable_and_tracks_undo() {
    check(
        r#"
        let report = pkt.sprintf("%IP.src%{UDP::%r,UDP.dport%}");
        let original = sprintf(pkt, "%IP.ttl%");
        pkt.setfieldval(0, "ttl", 10);
        let changed = pkt.sprintf("%IP.ttl%") == "10";
        let restored = pkt.undo() && pkt.sprintf("%IP.ttl%") == original;
        report == "192.0.2.1:9000" && changed && restored && pkt.getfieldval(1, "len") == 10
    "#,
    );
    let mut runtime = InteractiveRuntime::new();
    assert!(
        runtime
            .complete("spri")
            .iter()
            .any(|name| name == "sprintf")
    );
    assert!(
        api_inventory::user_help_topic("sprintf")
            .unwrap()
            .contains("%IP.src%")
    );
    assert!(runtime.submit(SETUP).success);
    assert!(!runtime.submit(r#"pkt.sprintf("%IP.ttl")"#).success);
    assert_eq!(
        runtime.submit(r#"pkt.sprintf("%IP.proto%")"#).output.trim(),
        "udp"
    );
}

#[test]
fn packet_layer_views_keep_header_only_default() {
    check(r#"pkt.layers().len() == 2 && pkt.layers(true) == ["ipv4", "udp", "raw"]"#);
    check(r#"pkt.firstlayer().protocol == "ipv4" && pkt.lastlayer().protocol == "raw""#);
    check(
        r#"pkt["UDP"].fields.dport == 9000 && pkt[1].protocol == "udp" && pkt.getfieldval("dport") == 9000"#,
    );
    check(
        r#"pkt.haslayer("Raw") && pkt["Raw"].fields.load == hex_bytes("4869") && pkt.getfieldval("load") == layer_bytes(pkt, 2)"#,
    );
    check(r#"items["Raw"].length == 2 && items.getlayer("Raw")[1].offset == 28"#);
}

#[test]
fn snapshots_do_not_break_edit_history() {
    check(
        r#"
        let before = pkt["IP"];
        let bytes = raw(pkt);
        pkt.setfieldval(0, "ttl", 10);
        let edited = pkt["IP"].fields.ttl == 10 && before.fields.ttl != 10;
        let restored = pkt.undo() && raw(pkt) == bytes;
        edited && restored && pkt.redo() && pkt.getfieldval("ttl") == 10
    "#,
    );
}

#[test]
fn scapy_2_8_display_vectors() {
    let mut engine = ScriptEngine::new();
    let _ = engine.eval(r#"let b = hex_bytes("486900Ff");"#).unwrap();
    for (code, expected) in [
        ("linehexdump(b)", "48 69 00 FF  Hi.."),
        ("linehexdump(b, true)", "Hi.."),
        ("linehexdump(b, false, true)", "48 69 00 FF"),
        ("linehexdump(b, true, true)", ""),
        ("chexdump(b)", "0x48, 0x69, 0x00, 0xff"),
        ("repr_hex(b)", "486900ff"),
        (r#"linehexdump(hex_bytes("207e7f80"))"#, "20 7E 7F 80   ~.."),
        (r#"linehexdump(hex_bytes(""))"#, "  "),
        (r#"chexdump(hex_bytes(""))"#, ""),
    ] {
        assert_eq!(engine.eval(code).unwrap().into_string().unwrap(), expected);
    }
}

#[test]
fn dumps_match_across_packet_blob_and_stack() {
    check(
        "linehexdump(stack) == linehexdump(pkt) && chexdump(pkt) == chexdump(raw(pkt)) && repr_hex(stack) == repr_hex(raw(pkt))",
    );
    check("hex_bytes(bytes_hex(pkt)) == raw(pkt) && hex_bytes(repr_hex(stack)) == raw(pkt)");
}

#[test]
fn conversion_rejects_bad_data_and_large_displays() {
    let mut engine = ScriptEngine::new();
    for code in [
        r#"hex_bytes("A")"#,
        r#"hex_bytes("a b")"#,
        r#"hex_bytes("é")"#,
        "hex_bytes(blob(1,255))",
        "chexdump(blob(43692,0))",
        "repr_hex(blob(65536,0))",
    ] {
        assert!(engine.eval(code).is_err(), "{code}");
    }
}

#[test]
fn packet_list_filter_preserves_originals() {
    check(
        r#"let selected = items.filter(|p| p.get(0,"ttl") == 10); let saved = selected[0]; saved.set(0,"ttl",3); selected.length == 1 && items[-1].get(0,"ttl") == 10"#,
    );
    check(
        r#"items["IP"].length == 2 && items.filter("UDP").length == 2 && items.filter("TCP").length == 0"#,
    );
}

#[test]
fn project_matching_layers_and_resolve_aliases() {
    check(
        r#"let fields = items.getlayer("IP"); fields.len() == 2 && fields[1].fields.ttl == 10 && items.getlayer("UDP",1).len() == 0 && items.getlayer("TCP").len() == 0"#,
    );
    check(r#"pkt.haslayer("IP") && pkt.getlayer("UDP").protocol == "udp""#);
}

#[test]
fn list_range_and_iteration() {
    check(r#"let count = 0; for p in items { if p.haslayer("UDP") { count += 1; } } count == 2"#);
    check(
        r#"items.slice(-1,20)[0].get(0,"ttl") == 10 && items.slice(-100,-1).length == 1 && items.slice(2,0).length == 0"#,
    );
}

#[test]
fn list_errors_and_empty_list() {
    let mut engine = ScriptEngine::new();
    let _ = engine.eval(SETUP).unwrap();
    for code in [
        "items[-3]",
        "items.get(-1)",
        "PacketList([pkt,42])",
        "items.filter(|p| 1)",
        r#"items.getlayer("IP",-1)"#,
    ] {
        assert!(engine.eval(code).is_err(), "{code}");
    }
    check(
        r#"PacketList().nsummary() == "" && PacketList().show() == "" && PacketList().hexdump() == """#,
    );
}

#[test]
fn navigation_and_local_metadata_are_read_only() {
    check(
        r#"
        let inner = pkt.payload;
        let outer = pkt.underlayer(inner.index);
        inner.protocol == "udp" && outer.protocol == "ipv4" &&
        pkt.payload_of(inner.index).protocol == "raw" && pkt.underlayer(0) == () &&
        pkt.payload_of(2) == () && pkt.wirelen == () && pkt.link_type == () &&
        pkt.original == raw(pkt) && pkt.time_micros == pkt.copy().time_micros
    "#,
    );
}

#[test]
fn selected_packet_keeps_record_metadata_without_network_io() {
    let mut engine = ScriptEngine::new();
    let data = engine
        .eval(&format!("{SETUP} raw(pkt)"))
        .unwrap()
        .cast::<rhai::Blob>();
    let mut record = rscapy_pcap::reader::CaptureRecord {
        seconds: 11,
        microseconds: 125000,
        original_length: 90,
        captured_length: data.len() as u32,
        link_type: 101,
        data,
    };
    let mut runtime = InteractiveRuntime::new();
    runtime.inspect_live_record(&record).unwrap();
    let result = runtime.submit("selected_packet.time == 11.125 && selected_packet.wirelen == 90 && selected_packet.link_type == 101");
    assert_eq!(result.output.trim(), "true");
    record.captured_length += 1;
    assert!(runtime.inspect_live_record(&record).is_err());
    assert!(!runtime.network_armed());
}

#[test]
fn prefix_and_capture_snapshots_work_end_to_end() {
    use rscapy_pcap::ngwriter::PcapNgWriter;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.pcapng");
    let mut engine = ScriptEngine::new();
    let data = engine
        .eval(&format!("{SETUP} raw(pkt)"))
        .unwrap()
        .cast::<rhai::Blob>();
    let mut writer = PcapNgWriter::new(std::fs::File::create(&path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    writer
        .packet(link, 1_700_000_000_123_456, 90, &data)
        .unwrap();
    writer.packet(link, 1, 1, &[0]).unwrap();
    writer.finish().unwrap();

    let _ = engine
        .eval(&format!(
            "let file = {:?}; let cap = rdpcap(file, 1);",
            path.to_str().unwrap()
        ))
        .unwrap();
    let result = engine
        .eval(
            r#"
        let subset = PacketList(cap);
        let copy = subset[0];
        copy.set(0, "ttl", 10);
        cap.length == 1 && cap[-1].get(0,"ttl") != 10 && subset["UDP"].length == 1
    "#,
        )
        .unwrap();
    assert!(result.as_bool().unwrap());
    let metadata = engine
        .eval(
            r#"
        let saved = PacketList([copy]).filter("UDP").slice(0, 1);
        let fork = saved[0].copy();
        let edited = replace_bytes(fork, 28, 1, hex_bytes("41"));
        let same = edited.original == raw(cap[0]) && edited.original != raw(edited) &&
            edited.time_micros == 1700000000123456 && edited.wirelen == 90 &&
            edited.length == 30 && edited.link_type == cap[0].link_type;
        edited.reset();
        same && raw(edited) == raw(cap[0]) && fork.getfieldval("ttl") == 10
    "#,
        )
        .unwrap();
    assert!(metadata.as_bool().unwrap());
    assert!(engine.eval("cap[-2]").is_err());
    assert!(engine.eval("rdpcap(file, 33)").is_err());
    assert!(engine.eval("rdpcap(file, 0)").is_err());
    assert!(
        engine
            .eval("PacketList(rdpcap(file, -1))")
            .unwrap_err()
            .contains("Record 1")
    );
}

#[test]
fn wifi_capture_link_types_and_help() {
    use rscapy_pcap::{collection::CaptureCollection, reader::CaptureRecord};
    let dir = tempfile::tempdir().unwrap();
    for link_type in [105, 127] {
        let mut data = if link_type == 127 {
            vec![0, 0, 8, 0, 0, 0, 0, 0]
        } else {
            vec![]
        };
        data.extend([0xd4, 0, 0, 0, 2, 0, 0, 0, 0, 1]);
        let mut capture = CaptureCollection::default();
        capture
            .push(CaptureRecord {
                seconds: 1,
                microseconds: 0,
                link_type,
                captured_length: data.len() as u32,
                original_length: data.len() as u32,
                data,
            })
            .unwrap();
        let path = dir.path().join(format!("{link_type}.pcapng"));
        capture.write_pcapng(&path).unwrap();
        let mut engine = ScriptEngine::new();
        let script = format!(
            r#"let cap = rdpcap({:?}); let p = cap[0]; p.haslayer("Dot11") && p.getfieldval("subtype") == 13 && p.link_type == {link_type}"#,
            path.to_str().unwrap()
        );
        assert!(engine.eval(&script).unwrap().as_bool().unwrap());
    }
    check(
        r#"ls("Dot11").contains("addr1") && ls(pkt).contains("ttl") && help("RadioTap").contains("present")"#,
    );
}

#[test]
fn list_reports_and_public_discovery() {
    let mut runtime = InteractiveRuntime::new();
    let setup = runtime.submit(SETUP);
    assert!(setup.success, "{}", setup.output);
    for name in ["nsummary", "show", "hexdump"] {
        let result = runtime.submit(&format!("items.{name}()"));
        assert!(result.success, "{}", result.output);
        assert!(result.output.contains("0000 ") && result.output.contains("0001 "));
    }
    for name in [
        "linehexdump",
        "chexdump",
        "repr_hex",
        "bytes_hex",
        "hex_bytes",
        "PacketList.filter",
        "PacketList.slice",
        "PacketList.getlayer",
        "PacketList.nsummary",
        "PacketList.show",
        "PacketList.hexdump",
    ] {
        assert!(api_inventory::user_help_topic(name).is_ok(), "{name}");
        assert!(
            api_inventory::registry()
                .unwrap()
                .complete(name)
                .iter()
                .any(|entry| entry == name)
        );
    }
}
