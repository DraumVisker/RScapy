use rhai::{Blob, Engine, Scope};
use rscapy_script::{interactive_runtime::MAX_OUTPUT, packet_api};

fn engine() -> Engine {
    let mut engine = Engine::new();
    packet_api::register(&mut engine);
    engine
}

#[test]
fn explore_browses_and_resolves_shortcuts() {
    let e = engine();
    let listing = e.eval::<String>("explore()").unwrap();
    let ids: Vec<_> = listing
        .lines()
        .map(|l| l.split_once(" | ").unwrap().0)
        .collect();
    assert!(ids.contains(&"udp"));
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    let ip = e.eval::<String>(r#"explore(" IP ")"#).unwrap();
    assert!(ip.contains("ipv4 |") && ip.contains("  id |"), "{ip}");
    assert!(
        e.eval::<String>(r#"explore("no-such-protocol")"#)
            .unwrap()
            .is_empty()
    );
    for n in [128, 129] {
        assert_eq!(
            e.eval::<String>(&format!("explore(\"{}\")", "x".repeat(n)))
                .is_ok(),
            n == 128
        );
    }
}

#[test]
fn diagram_uses_absolute_bit_bases_and_never_guesses_dynamic_positions() {
    let e = engine();
    let ip = e.eval::<String>(r#"rfc("IP")"#).unwrap();
    assert!(ip.contains("32..47 | id"));
    assert!(
        ip.contains("      32 | ################                 | id\n"),
        "{ip}"
    );
    let rarp = e.eval::<String>(r#"rfc("rarp")"#).unwrap();
    let (ranges, diagram) = rarp.split_once("Bit base").unwrap();
    assert!(ranges.contains("dynamic/unknown | sha"));
    assert!(!diagram.contains(" | sha\n"));
    assert!(e.eval::<String>(r#"rfc("no-such-protocol")"#).is_err());
}

fn parse(e: &Engine, text: &str) -> Result<Blob, Box<rhai::EvalAltResult>> {
    let mut scope = Scope::new();
    scope.push("dump", text.to_owned());
    e.eval_with_scope(&mut scope, "import_hexcap(dump)")
}

#[test]
fn tcpdump_words_scapy_bytes_and_rscapy_bars() {
    let e = engine();
    let expected = b"A| B\x00";
    for dump in [
        "\t0x0000:  417c 2042 00                             A| B.\r\n",
        "0000  41 7C 20 42 00                                   A| B.",
        "00000000  41 7c 20 42 00  |A| B.|",
        "\n0X0000: 417C\r\n\n0002  20  42\t00\n",
    ] {
        assert_eq!(parse(&e, dump).unwrap(), expected);
    }
    assert_eq!(parse(&e, "0000  41 42  AB").unwrap(), [65, 66, 171]);
    assert_eq!(
        parse(&e, &format!("0000  {:48}  AB", "41 42")).unwrap(),
        b"AB"
    );
    assert!(parse(&e, " \n").unwrap().is_empty());
    assert!(
        e.eval::<bool>("let b = blob(4096, 124); import_hexcap(hexdump(b)) == b")
            .unwrap()
    );
}

#[test]
fn malformed_rows_are_not_silently_truncated() {
    let e = engine();
    for dump in [
        "0000:: 41",
        "0x: 41",
        "0000  41  GG",
        "0000  41  |A",
        "0000  41  |B|",
        "0000  41  A junk",
        "0000  41  |A| extra",
        "0000  41\n0000  42",
        "0000  41\n0002  42",
        "0000  41\n... 1 bytes omitted",
        "0000  00  é",
        "0000  123",
        "0000  123456",
        "0000  0000 0000 0000 0000 0000 0000 0000 0000 ff",
        "0000  |hi|",
    ] {
        assert!(parse(&e, dump).is_err(), "{dump:?}");
    }
}

#[test]
fn byte_and_source_limits_are_inclusive() {
    use std::fmt::Write;
    let e = engine();
    let mut dump = String::new();
    for offset in (0..65520).step_by(16) {
        writeln!(dump, "{offset:04x}  {}", "abcd ".repeat(8)).unwrap();
    }
    dump.push_str("fff0  0000 0000 0000 0000 0000 0000 0000 ff");
    assert_eq!(parse(&e, &dump).unwrap().len(), 65535);
    assert!(parse(&e, &format!("{dump} 00")).is_err());
    let padded = format!("0000  01{}", " ".repeat(MAX_OUTPUT - 8));
    assert_eq!(parse(&e, &padded).unwrap(), [1]);
    assert!(parse(&e, &format!("{padded} ")).is_err());
}
