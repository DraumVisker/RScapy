//! Plain-text oracle: Scapy 2.8.0, conf.color_theme = NoTheme(). Packet values
//! are decoded from the same wire bytes before comparing output, not rebuilt.
use rscapy_script::{evaluator::ScriptEngine, interactive_runtime::InteractiveRuntime};

const SETUP: &str = r#"
    let stack = IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hi");
    let p = stack.build();
    let b = raw(p);
"#;
const DUMP: &str = "0000  45 00 00 1E 00 00 00 00 40 11 F6 CB C0 00 02 01  E.......@.......\n0010  C0 00 02 02 C0 00 23 28 00 0A 50 44 48 69        ......#(..PDHi";
const LINE: &str = "45 00 00 1E 00 00 00 00 40 11 F6 CB C0 00 02 01 C0 00 02 02 C0 00 23 28 00 0A 50 44 48 69  E.......@.............#(..PDHi";

fn text(engine: &mut ScriptEngine, call: &str) -> String {
    engine
        .eval(call)
        .unwrap_or_else(|e| panic!("{call}: {e}"))
        .into_string()
        .unwrap()
}

fn check(engine: &mut ScriptEngine, code: &str) {
    assert!(
        engine
            .eval(code)
            .unwrap_or_else(|e| panic!("{code}: {e}"))
            .as_bool()
            .unwrap(),
        "{code}"
    );
}

#[test]
fn no_theme_dump_matches_for_blob_stack_and_packet() {
    let mut native = ScriptEngine::new();
    let mut scapy = ScriptEngine::with_scapy_views();
    let _ = native.eval(SETUP).unwrap();
    let _ = scapy.eval(SETUP).unwrap();
    for input in ["b", "stack", "p"] {
        assert_eq!(text(&mut native, &format!("hexdump({input}, true)")), DUMP);
        assert_eq!(text(&mut native, &format!("hexstr({input}, 0, 0)")), LINE);
        assert_eq!(text(&mut scapy, &format!("hexdump({input})")), DUMP);
        assert_eq!(text(&mut scapy, &format!("hexstr({input})")), LINE);
        assert!(
            text(&mut native, &format!("hexdump({input})")).starts_with("00000000  45 00 00 1e")
        );
    }
    check(
        &mut scapy,
        "import_hexcap(hexdump(p)) == b && raw(b) == b && raw(stack) == b",
    );
    check(
        &mut native,
        "hexstr(p) == repr_hex(b) && hexstr(b) == repr_hex(b)",
    );
}

#[test]
fn utf8_flags_and_empty_inputs_match_scapy() {
    let mut e = ScriptEngine::with_scapy_views();
    for (call, expected) in [
        (r#"hexdump("")"#, ""),
        (r#"hexstr("")"#, "  "),
        (r#"hexstr("é")"#, "C3 A9  .."),
        (r#"chexdump("é", true)"#, "0xc3, 0xa9"),
        (r#"hexstr("é", 1, 0, false)"#, ".."),
        (r#"hexstr("é", false, true, true)"#, "C3 A9"),
        (r#"linehexdump("é", 1, 1, true)"#, ""),
        (r#"linehexdump("é", true, false, true)"#, ".."),
        (
            r#"hexdump(hex_bytes("0080616263646566207f7e0a0102030405"))"#,
            "0000  00 80 61 62 63 64 65 66 20 7F 7E 0A 01 02 03 04  ..abcdef .~.....\n0010  05                                               .",
        ),
    ] {
        assert_eq!(text(&mut e, call), expected, "{call}");
    }
    check(
        &mut e,
        r#"bytes_hex("é") == hex_bytes("63336139") && hex_bytes(bytes_hex("é")) == hex_bytes("c3a9")"#,
    );
}

#[test]
fn explicit_print_reaches_the_runtime_sink_once() {
    let mut rt = InteractiveRuntime::with_scapy_views();
    for (call, expected) in [
        (
            r#"hexdump("Hi", false);"#,
            "0000  48 69                                            Hi\n",
        ),
        (r#"chexdump("Hi", false);"#, "0x48, 0x69\n"),
        (r#"linehexdump("Hi", 0, 1, false);"#, "48 69\n"),
    ] {
        let result = rt.submit(call);
        assert!(result.success, "{}", result.output);
        assert_eq!(result.output, expected);
        let saved = rt.submit(r#"let returned = hexdump("Hi", true);"#);
        assert!(saved.success && saved.output.is_empty());
        assert_eq!(
            rt.submit("returned").output,
            "0000  48 69                                            Hi\n"
        );
        assert!(!rt.network_armed());
    }
}

#[test]
fn complete_or_error_never_omit_rows() {
    let mut engine = ScriptEngine::with_scapy_views();
    check(&mut engine, "hexdump(blob(58249)).len() == 262144");
    check(&mut engine, "chexdump(blob(43691)).len() == 262144");
    check(&mut engine, "linehexdump(blob(65535)).len() == 262141");
    for call in [
        "raw(blob(65536))",
        "hexdump(blob(58250))",
        "chexdump(blob(43692))",
        "hexstr(blob(1), 2)",
        "linehexdump(blob(2), (), true)",
        "hexdiff(blob(1), 2, \"auto\")",
        "hexdiff(blob(2), blob(4), \"bad\")",
    ] {
        assert!(engine.eval(call).is_err(), "{call}");
    }
}

#[test]
fn profile_and_explicit_diff_preserve_whitespace_and_accept_mixed_inputs() {
    let mut engine = ScriptEngine::with_scapy_views();
    let _ = engine.eval(SETUP).unwrap();
    let expected = "0000        68 69                                              hi\n     0000   68 6F                                              ho";
    for call in [
        r#"hexdiff("hi", "ho")"#,
        r#"hexdiff(hex_bytes("6869"), hex_bytes("686f"))"#,
        r#"hexdiff("hi", "ho", "wagnerfischer")"#,
    ] {
        assert_eq!(text(&mut engine, call), expected);
    }
    assert_eq!(
        text(&mut engine, r#"hexdiff("abc", "axbc", "difflib", false)"#),
        "0000        61    62 63                                        a bc\n     0000   61 78 62 63                                        axbc"
    );
    check(
        &mut engine,
        r#"hexdiff(p,b)==hexdiff(b,stack,"auto") && hexdiff(p,p)==hexdiff(stack,stack)"#,
    );
}

#[test]
fn profile_pem_and_end_slots_are_isolated_and_strict() {
    let mut e = ScriptEngine::with_scapy_views();
    e.set_bytes("bytes49", (0..49).collect());
    let pem = "-----BEGIN UNKNOWN-----\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v\nMA==\n-----END UNKNOWN-----\n";
    assert_eq!(text(&mut e, "der2pem(bytes49)"), pem);
    e.set_bytes("pem", pem.replace('\n', "\r\n").into_bytes());
    check(
        &mut e,
        "pem2der(pem) == bytes49 && pem2der(der2pem(blob(0))) == blob(0)",
    );
    assert_eq!(
        text(&mut e, "der2pem(blob(0))"),
        "-----BEGIN UNKNOWN-----\n\n-----END UNKNOWN-----\n"
    );
    check(
        &mut e,
        r#"let b = hex_bytes("616263"); fletcher16_checkbytes(b,2)==hex_bytes("1725") && fletcher16_checkbytes(b,3)==hex_bytes("8c4c") && fletcher16_checkbytes(blob(0),0)==hex_bytes("ffff") && repr_hex(b)=="616263""#,
    );
    for call in [
        "fletcher16_checkbytes(b,4)",
        "fletcher16_checkbytes(b,-1)",
        "fletcher16_checkbytes(blob(65535),65534)",
        "der2pem(blob(65536))",
        "pem2der(blob(1,255))",
        "pem2der(pem + pem)",
        r#"der2pem(b,"X\nY")"#,
    ] {
        assert!(e.eval(call).is_err(), "{call}");
    }
    let mut native = ScriptEngine::new();
    assert!(text(&mut native, "der2pem(blob(1))").starts_with("-----BEGIN CERTIFICATE"));
    assert!(native.eval("fletcher16_checkbytes(blob(0),0)").is_err());
}

#[test]
fn layer_names_padding_and_profile_do_not_leak_into_native_defaults() {
    let mut engine = ScriptEngine::with_scapy_views();
    let _ = engine.eval(SETUP).unwrap();
    check(
        &mut engine,
        r#"p.layers() == ["IP","UDP","Raw"] && p.layers(true) == ["ipv4","udp","raw"] && p.summary() == p.summary("scapy") && p.show() == p.show(true)"#,
    );
    check(
        &mut engine,
        r#"let padded = packet("IP", b + blob(4)); padded.layers() == ["IP","UDP","Raw","Padding"] && padded.haslayer("Padding") && !p.haslayer("Padding")"#,
    );
    check(
        &mut engine,
        r#"let tagged = packet("Ether",hex_bytes("020000000001020000000002810000010800") + b); tagged.layers()==["Ether","Dot1Q","IP","UDP","Raw"] && tagged.haslayer("802.1Q") && tagged.haslayer("Ethernet")"#,
    );
    let mut native = ScriptEngine::new();
    let _ = native.eval(SETUP).unwrap();
    check(
        &mut native,
        r#"p.layers() == ["ipv4","udp"] && p.layers("scapy") == ["IP","UDP","Raw"] && p.show() != p.show(true)"#,
    );
}

#[test]
fn remove_payload_on_decoded_headers_preserves_explicit_fields_and_history() {
    let mut e = ScriptEngine::new();
    let _ = e.eval(SETUP).unwrap();
    check(
        &mut e,
        r#"let q=p.copy(); q.remove_payload(); raw(q)==hex_bytes("4500001e000000004011f6cbc0000201c0000202") && q.layers(true)==["ipv4"] && q.original==b && raw(p)==b"#,
    );
    check(
        &mut e,
        "q.remove_payload(); q.undo() && raw(q)==b && q.redo() && q.length==20",
    );
    check(
        &mut e,
        "q.reset(); q.remove_payload(1); raw(q)==slice_bytes(p,0,28) && q.original==b",
    );
    for call in ["q.remove_payload(3)", "q.remove_payload(-1)"] {
        assert!(e.eval(call).is_err());
    }
    check(&mut e, "q.length==28 && q.undo() && raw(q)==b");
}
