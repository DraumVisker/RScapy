use rscapy_pcap::{ngwriter::PcapNgWriter, stream::CaptureStream};
use rscapy_script::evaluator::ScriptEngine;
use std::{fs, path::Path};

fn check(engine: &mut ScriptEngine, script: &str) {
    assert!(engine.eval(script).unwrap().as_bool().unwrap(), "{script}");
}

fn fixture(path: &Path) {
    let mut file = PcapNgWriter::new(fs::File::create(path).unwrap()).unwrap();
    let id = file.add_interface(101, 65535).unwrap();
    let data = ScriptEngine::new()
        .eval(r#"raw((IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hi")).build())"#)
        .unwrap()
        .cast::<rhai::Blob>();
    file.packet(id, 1_234_567, 90, &data).unwrap();
    file.packet(id, 1_234_568, 30, &data).unwrap();
    file.finish().unwrap();
}

#[test]
fn streams_beyond_collection_capacity_after_snaplen_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    let output = dir.path().join("output");
    let mut file = PcapNgWriter::new(fs::File::create(&input).unwrap()).unwrap();
    let id = file.add_interface(1, 65535).unwrap();
    file.packet(id, 1, 2, &[1, 2]).unwrap();
    file.packet(id, 2, 1, &[3]).unwrap();
    file.finish().unwrap();
    let mut e = ScriptEngine::new();
    check(
        &mut e,
        &format!("let w = PcapWriter({output:?},1,1); let r = PcapReader({input:?}); true"),
    );
    assert!(
        e.eval("w.write(r.read_record())")
            .unwrap_err()
            .contains("Invalid PCAP record")
    );
    assert_eq!(fs::metadata(&output).unwrap().len(), 24);
    check(
        &mut e,
        &format!(
            "let f = r.read_record(); for i in 0..40 {{ w.write(f); }} w.close();
        let copy = PcapReader({output:?}); let n = 0;
        while copy.read_record() != () {{ n += 1; }} n == 40"
        ),
    );
}

#[test]
fn incremental_roundtrip_and_shared_close() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("source.pcapng");
    let output = dir.path().join("out.pcap");
    fixture(&input);
    let mut e = ScriptEngine::new();
    check(
        &mut e,
        &format!(
            r#"let r = PcapReader({input:?}); let a = r;
        let w = PcapWriter({output:?}, r.link_type, 30); let b = w;
        let p = r.read_packet(); w.write(p);
        p.link_type == r.link_type && p.time_micros == 1234567 && p.wirelen == 90 && p.length == 30"#
        ),
    );
    assert_eq!(fs::metadata(&output).unwrap().len(), 70);
    assert!(
        e.eval(r#"p.set(0,"ttl",10); w.write(p)"#)
            .unwrap_err()
            .contains("edited truncated")
    );
    check(
        &mut e,
        "let q = a.read_packet(); b.write(q); q.time_micros == 1234568 && r.read_packet() == () && a.read_record() == ()",
    );
    assert_eq!(fs::metadata(&output).unwrap().len(), 116);
    check(&mut e, "a.close(); r.close(); b.close(); w.close(); true");
    for code in [
        "r.read_packet()",
        "a.read_record()",
        "w.write(q)",
        "r.link_type",
    ] {
        assert!(e.eval(code).unwrap_err().contains("closed"));
    }
    let before = fs::read(&output).unwrap();
    assert!(e.eval(&format!("PcapWriter({output:?})")).is_err());
    assert_eq!(before, fs::read(&output).unwrap());
    let mut actual = CaptureStream::open(&output, 3, 60).unwrap();
    for record in CaptureStream::open(&input, 3, 60).unwrap() {
        let (a, b) = (record.unwrap(), actual.next().unwrap().unwrap());
        assert_eq!(
            (
                a.seconds,
                a.microseconds,
                a.link_type,
                a.original_length,
                a.data
            ),
            (
                b.seconds,
                b.microseconds,
                b.link_type,
                b.original_length,
                b.data
            )
        );
    }
    assert!(actual.next().is_none());
}

#[test]
fn malformed_frame_is_recoverable_but_torn_file_is_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("bad.pcapng");
    let output = dir.path().join("copy.pcap");
    let mut file = PcapNgWriter::new(fs::File::create(&input).unwrap()).unwrap();
    let id = file.add_interface(101, 65535).unwrap();
    file.packet(id, 2_000_003, 99, &[255]).unwrap();
    file.finish().unwrap();
    let mut e = ScriptEngine::new();
    check(
        &mut e,
        &format!("let r = PcapReader({input:?}, 1, 1); true"),
    );
    assert!(
        e.eval("r.read_packet()")
            .unwrap_err()
            .contains("read_record")
    );
    check(
        &mut e,
        &format!(
            r#"let f = r.read_record(); let w = PcapWriter({output:?}, f.link_type);
        w.write(f); w.write(f); w.close();
        f.seconds == 2 && f.microseconds == 3 && f.wirelen == 99 && f.caplen == 1 && f.data[0] == 255 && r.read_record() == ()"#
        ),
    );
    fs::OpenOptions::new()
        .write(true)
        .open(&output)
        .unwrap()
        .set_len(57)
        .unwrap();
    check(
        &mut e,
        &format!("let t = PcapReader({output:?}); t.read_record().data[0] == 255"),
    );
    assert!(e.eval("t.read_record()").is_err());
    check(&mut e, "t.read_record() == ()");
}

#[test]
fn limits_and_validation_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    let output = dir.path().join("output");
    fixture(&input);
    let mut e = ScriptEngine::new();
    for args in ["0,1", "1,-1", "65537,1", "1,67108865"] {
        assert!(e.eval(&format!("PcapReader({input:?},{args})")).is_err());
    }
    for args in ["-1", "1,0", "1,65536"] {
        assert!(e.eval(&format!("PcapWriter({output:?},{args})")).is_err());
    }
    assert!(!output.exists());
    check(
        &mut e,
        &format!(
            "let r = PcapReader({input:?},1,30); let p = r.read_packet(); r.read_packet() == ()"
        ),
    );
    check(
        &mut e,
        &format!("let a = PcapReader({input:?},2,59); a.read_record().caplen == 30"),
    );
    assert!(
        e.eval("a.read_record()")
            .unwrap_err()
            .contains("byte limit")
    );
    check(
        &mut e,
        &format!("let w = PcapWriter({output:?}); a.read_record() == ()"),
    );
    assert!(
        e.eval("w.write(p)")
            .unwrap_err()
            .contains("link type mismatch")
    );
    assert_eq!(fs::metadata(output).unwrap().len(), 24);
}

#[test]
fn handle_budget_counts_files_not_aliases_and_releases_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input");
    let output = dir.path().join("output");
    fixture(&input);
    let mut e = ScriptEngine::new();
    check(
        &mut e,
        &format!(
            "let readers = []; for i in 0..8 {{ readers.push(PcapReader({input:?})); }} let alias = readers[0]; true"
        ),
    );
    let create = format!("PcapWriter({output:?})");
    assert!(e.eval(&create).unwrap_err().contains("handle limit"));
    assert!(!output.exists());
    check(&mut e, &format!("alias.close(); let w = {create}; true"));
    assert!(
        e.eval(&format!("PcapReader({input:?})"))
            .unwrap_err()
            .contains("handle limit")
    );
    e.unset("w");
    check(
        &mut e,
        &format!("let r = PcapReader({input:?}); r.read_record().caplen == 30"),
    );
}
