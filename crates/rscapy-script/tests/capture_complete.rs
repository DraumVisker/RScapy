use rscapy_pcap::{collection::CaptureCollection, ngwriter::PcapNgWriter};
use rscapy_script::evaluator::ScriptEngine;
use std::fs;

const PACKET: &str =
    r#"let p = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hi")).build();"#;

fn fixture(path: &std::path::Path, count: usize) {
    let data = ScriptEngine::new()
        .eval(&format!("{PACKET} raw(p)"))
        .unwrap()
        .cast::<rhai::Blob>();
    let mut writer = PcapNgWriter::new(fs::File::create(path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    for i in 0..count {
        writer
            .packet(
                link,
                1234567 + i as u64,
                if i == 0 { 90 } else { 30 },
                &data,
            )
            .unwrap();
    }
    writer.finish().unwrap();
}

#[test]
fn negative_indices_and_atomic_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    fixture(&input, 2);
    let before = fs::read(&input).unwrap();
    let mut engine = ScriptEngine::new();
    assert!(
        engine
            .eval(&format!(
                r#"let c = rdpcap({input:?}); let q = c.get(-1); let old = raw(q);
        q.set(0,"ttl",10); q.original == old && raw(c[-1]) == old && c.get(-2).wirelen == 90"#
            ))
            .unwrap()
            .as_bool()
            .unwrap()
    );
    for invalid in [
        "c.get(-3)",
        "c.get(2)",
        "c.replace(-3,q)",
        "c.replace(0,q)",
        "c.replace(1,c.get(0))",
    ] {
        assert!(engine.eval(invalid).is_err(), "{invalid}");
    }
    assert!(engine.eval("let unchanged = raw(c[1]) == old; c.replace(-1,q); unchanged && raw(c[1]) == raw(q) && raw(c[0]) == old && q.original == old && c[1].time_micros == 1234568").unwrap().as_bool().unwrap());
    assert_eq!(fs::read(input).unwrap(), before);
}

#[test]
fn both_writers_preserve_snapshots_and_refuse_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    fixture(&input, 2);
    let original = CaptureCollection::read(&input).unwrap();
    for writer in ["wrpcap", "wrpcapng"] {
        for (i, source) in ["c", "PacketList(c)", "[c[0], c[1]]", "c.get(0)", "p"]
            .iter()
            .enumerate()
        {
            let output = dir.path().join(format!("{writer}{i}"));
            let mut engine = ScriptEngine::new();
            let call = format!("{writer}({output:?}, {source})");
            let _ = engine
                .eval(&format!("{PACKET} let c = rdpcap({input:?}); {call}"))
                .unwrap();
            let loaded = CaptureCollection::read(&output).unwrap();
            assert_eq!(loaded.len(), if i < 3 { 2 } else { 1 });
            for (j, record) in loaded.records().iter().enumerate() {
                let expected = original.get(j).unwrap();
                assert_eq!(record.data, expected.data);
                assert_eq!(record.link_type, expected.link_type);
                if i != 4 {
                    assert_eq!(
                        (record.seconds, record.microseconds, record.original_length),
                        (
                            expected.seconds,
                            expected.microseconds,
                            expected.original_length
                        )
                    );
                }
            }
            let before = fs::read(&output).unwrap();
            assert!(engine.eval(&call).is_err());
            assert_eq!(fs::read(output).unwrap(), before);
        }
    }
}

#[test]
fn strict_reads_and_invalid_exports() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("large");
    let output = dir.path().join("reject");
    fixture(&input, 33);
    let mut engine = ScriptEngine::new();
    assert!(
        engine
            .eval(&format!(
                "let file = {input:?}; let c = rdpcap(file, #{{count:32}}); c.length == 32"
            ))
            .unwrap()
            .as_bool()
            .unwrap()
    );
    for args in [
        "",
        ", -1",
        ", #{}",
        ", #{count:33}",
        ", #{count:0}",
        ", #{count:-2}",
        ", #{count:true}",
        ", #{other:1}",
    ] {
        assert!(engine.eval(&format!("rdpcap(file{args})")).is_err());
    }
    let _ = engine
        .eval(
            r#"let t = c[0]; t.set(0,"ttl",10); let many = []; for i in 0..33 {many.push(c[1]);}"#,
        )
        .unwrap();
    for writer in ["wrpcap", "wrpcapng"] {
        for bad in ["[]", "PacketList()", "[c[1], 42]", "many", "t"] {
            assert!(
                engine
                    .eval(&format!("{writer}({output:?}, {bad})"))
                    .is_err(),
                "{bad}"
            );
            assert!(!output.exists());
        }
    }
}
