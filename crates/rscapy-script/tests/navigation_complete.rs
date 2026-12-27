use rscapy_script::{evaluator::ScriptEngine, native_packet::NativePacket, packet_api};

fn fixture() -> ScriptEngine {
    let mut engine = ScriptEngine::new();
    let _ = engine.eval(r#"let p = (IP("192.0.2.1", "192.0.2.2") / UDP(49152,9000) / Raw("Hi")).build(); let before = raw(p);"#).unwrap();
    engine
}

fn check(engine: &mut ScriptEngine, script: &str) {
    assert!(engine.eval(script).unwrap().as_bool().unwrap(), "{script}");
}

#[test]
fn exact_splices_and_size_boundary() {
    let mut e = fixture();
    e.set_bytes("fill", vec![0xaa; 65535 - 30]);
    check(
        &mut e,
        r#"
        let full = insert_bytes(p, p.length, fill);
        let back = full.remove_bytes(30, fill.len());
        let changed = replace_bytes(p, 28, 1, [0,255]);
        let again = changed.replace_bytes(28, 2, hex_bytes("48"));
        full.length == 65535 && full.modified && !back.modified && raw(back) == before &&
        changed.length == 31 && changed.slice_bytes(28,3) == hex_bytes("00ff69") &&
        changed.slice_bytes(0,28) == p.slice_bytes(0,28) && raw(again) == before &&
        raw(p.insert_bytes(30, [])) == before && raw(remove_bytes(p,30,0)) == before && raw(p) == before
    "#,
    );
    assert!(e.eval("full.insert_bytes(65535, [1])").is_err());
}

#[test]
fn rejected_edits_are_atomic() {
    let mut e = fixture();
    let _ = e
        .eval(r#"p.set(0,"ttl",10); let current = raw(p);"#)
        .unwrap();
    for script in [
        "p.insert_bytes(-1,[1])",
        "p.insert_bytes(31,[])",
        "p.remove_bytes(0,30)",
        "p.remove_bytes(29,2)",
        "p.replace_bytes(0,-1,[])",
        "p.replace_bytes(2,9223372036854775807,[])",
        "p.insert_bytes(0,[256])",
        "p.replace_bytes(28,1,[-1])",
        "p.insert_bytes(30,[true])",
        "p.remove_bytes(1,29)",
    ] {
        assert!(e.eval(script).is_err(), "{script}");
    }
    check(&mut e, "raw(p) == current && p.undo() && raw(p) == before");
}

#[test]
fn capture_forks_keep_provenance_not_history() {
    let data = fixture().eval("before").unwrap().cast::<rhai::Blob>();
    let packet = NativePacket::from_capture(&rscapy_pcap::reader::CaptureRecord {
        data,
        seconds: 123,
        microseconds: 456,
        original_length: 90,
        captured_length: 30,
        link_type: 101,
    })
    .unwrap();
    let mut engine = rhai::Engine::new();
    packet_api::register(&mut engine);
    let mut scope = rhai::Scope::new();
    scope.push("p", packet);
    assert!(
        engine
            .eval_with_scope::<bool>(
                &mut scope,
                r#"
        let original = raw(p);
        p.set(0,"ttl",10);
        let a = p.insert_bytes(30,[1]);
        let b = a.remove_bytes(30,1);
        let c = b.replace_bytes(28,1,[65]);
        let ok = !a.undo() && !b.redo() && !c.undo() && c.original == original &&
            c.time_micros == 123000456 && c.link_type == 101 && c.wirelen == 90 &&
            c.getfieldval("ttl") == 10 && c.modified && raw(b) == raw(p);
        c.reset();
        ok && raw(c) == original && p.undo() && raw(p) == original
    "#
            )
            .unwrap()
    );
}

#[test]
fn detached_navigation_and_public_aliases() {
    let mut e = fixture();
    check(
        &mut e,
        r#"
        let ip = firstlayer(p);
        let udp = p.payload;
        let tail = lastlayer(p);
        udp.fields.dport = 1;
        tail.fields.load[0] = 0;
        ip.index == 0 && ip.offset == 0 && ip.length == 20 && ip.protocol == "ipv4" &&
        udp.index == 1 && udp.offset == 20 && udp.length == 8 &&
        tail.index == 2 && tail.offset == 28 && tail.length == 2 && tail.protocol == "raw" &&
        underlayer(p,2).protocol == "udp" && p.underlayer(1).protocol == "ipv4" &&
        p.underlayer(0) == () && p.underlayer(3) == () && p.payload_of(2) == () &&
        p[1].fields.dport == 9000 && p["UDP"].fields.dport == p.getfieldval("dport") &&
        getfieldval(p,"IP","len") == 30 && p.getfieldval("UDP",0,"len") == 10 &&
        p.getfieldval(1,"len") == 10 && p.getfieldval("Raw","load") == hex_bytes("4869") &&
        p.getlayer("Raw").fields.load == p.getfieldval("load") && raw(p) == before
    "#,
    );
    for bad in [
        "p.getlayer(-1)",
        "p.underlayer(-1)",
        "p.getlayer(3)",
        "p.getlayer(\"UDP\",1)",
        "p.getfieldval(\"UDP\",-1,\"len\")",
        "p.getfieldval(\"_raw\")",
        "p.getfieldval(0,\"_raw\")",
        "p.getfieldval(\"IP\",\"dport\")",
    ] {
        assert!(e.eval(bad).is_err(), "{bad}");
    }
}

#[test]
fn repeated_layers_use_zero_based_occurrences() {
    check(
        &mut fixture(),
        r#"
        let frame = packet_hex("Ether", "00112233445566778899aabb810000078100000988b50102");
        let second = getlayer(frame,"Dot1Q",1);
        second.index == 2 && second.offset == 18 && frame.underlayer(2).index == 1 &&
        frame.getfieldval("Dot1Q","vlan") == 7 && frame.getfieldval("vlan",1,"vlan") == 9
    "#,
    );
}

#[test]
fn single_header_has_no_virtual_empty_raw() {
    check(
        &mut fixture(),
        r#"
        let single = packet_hex("IP", "450000140000000040fd0000c0000201c0000202");
        single.payload == () && single.underlayer(1) == () && single.lastlayer().index == 0 &&
        single.firstlayer().protocol == "ipv4"
    "#,
    );
}
