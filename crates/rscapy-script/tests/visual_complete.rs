use rscapy_script::evaluator::ScriptEngine;
use std::fs;

fn fixture() -> ScriptEngine {
    let mut engine = ScriptEngine::new();
    let _ = engine
        .eval(
            r#"
        let a = ipv4_udp("192.0.2.1","192.0.2.2",49152,9000,hex_bytes("616263"));
        let b = ipv4_udp("192.0.2.1","192.0.2.2",49152,9000,hex_bytes("78797a"));
        let first = raw(a); let second = raw(b);
        let c = a.copy(); c.set(0,"ttl",15);
        let items = PacketList([a,b,a,c,b]); let selected = PacketList([b,c]);
    "#,
        )
        .unwrap();
    engine
}

#[test]
fn selection_precedes_chart_computation() {
    let mut e = fixture();
    for (name, args) in [
        ("plot", "\"ttl\", "),
        ("diffplot", "\"ttl\", "),
        ("multiplot", "[\"ttl\",\"length\"], "),
        ("sequence", ""),
        ("afterglow", ""),
        ("conversations", ""),
    ] {
        for format in ["text", "svg"] {
            let script = format!(
                r#"items.{name}({args}#{{ start:1, stride:2, count:2, format:"{format}" }}) == selected.{name}({args}"{format}")"#
            );
            assert!(e.eval(&script).unwrap().as_bool().unwrap(), "{script}");
        }
    }
    assert!(
        e.eval("items.plot(#{count:1}) == PacketList(a).plot()")
            .unwrap()
            .as_bool()
            .unwrap()
    );
}

#[test]
fn charts_reject_invalid_selectors_and_never_write_files() {
    let mut e = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chart");
    for options in [
        "start:-1",
        "start:5",
        "stride:0",
        "stride:33",
        "stride:2,count:4",
        "count:0",
        "count:true",
        "format:0",
        "format:\"pdf\"",
        "invalid:0",
        &format!("path:{path:?}"),
    ] {
        assert!(
            e.eval(&format!("items.plot(#{{{options}}})")).is_err(),
            "{options}"
        );
    }
    assert!(!path.exists());
}

#[test]
fn masked_exports_hide_wire_data_and_preserve_sources() {
    let mut e = fixture();
    let dir = tempfile::tempdir().unwrap();
    for (method, header) in [
        ("svgdump", b"<svg".as_slice()),
        ("pngdump", b"\x89PNG\r\n\x1a\n"),
    ] {
        let mut files = vec![];
        for p in ["a", "b"] {
            let path = dir.path().join(format!("{method}-{p}"));
            let call = format!(r#"{p}.{method}({path:?}, "masked")"#);
            let _ = e.eval(&call).unwrap();
            let bytes = fs::read(&path).unwrap();
            assert!(bytes.starts_with(header));
            assert!(e.eval(&call).is_err());
            files.push(bytes);
        }
        assert!(
            files[0] == files[1],
            "{method} exposed a payload-dependent difference"
        );
    }
    assert!(
        e.eval("raw(a)==first && raw(b)==second && first!=second")
            .unwrap()
            .as_bool()
            .unwrap()
    );
}

#[test]
fn layers_only_documents_do_not_include_field_rows() {
    let mut e = fixture();
    let dir = tempfile::tempdir().unwrap();
    for (method, header) in [("pdfdump", "%PDF-"), ("psdump", "%!PS-Adobe-")] {
        let path = dir.path().join(method);
        assert!(
            e.eval(&format!(r#"a.{method}({path:?}, "unknown")"#))
                .is_err()
        );
        assert!(!path.exists());
        let call = format!(r#"a.{method}({path:?}, "layers")"#);
        let _ = e.eval(&call).unwrap();
        let doc = fs::read_to_string(&path).unwrap();
        assert!(doc.starts_with(header) && doc.trim_end().ends_with("%%EOF"));
        assert!(doc.contains("byte 20 / 8 bytes") && !doc.contains("ttl"));
        assert!(e.eval(&call).is_err());
    }
}
