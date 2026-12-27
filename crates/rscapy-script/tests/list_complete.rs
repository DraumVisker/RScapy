use rscapy_script::evaluator::ScriptEngine;

const SETUP: &str = r#"
    let p = (IP("192.0.2.1", "192.0.2.2") / UDP(1234, 9000) / Raw("Hi")).build();
    let u = packet_hex("udp", "0001000200080000");
    let items = PacketList([u, p, u, p]);
"#;

fn check(code: &str) {
    let result = ScriptEngine::new()
        .eval(&format!("{SETUP} {code}"))
        .unwrap();
    assert!(result.as_bool().unwrap(), "{code}");
}

#[test]
fn constructors_and_mutations_preserve_snapshots() {
    check(
        r#"
        let a = PacketList(p);
        let before = raw(p);
        p.set(0,"ttl",3);
        let b = PacketList(a);
        let c = b.copy();
        a.clear(); b.append(u); c.extend(b);
        let removed = c.remove(1);
        a.is_empty() && b.len() == 2 && c.length == 2 && raw(removed) == before
            && raw(c[0]) == before && raw(c[-1]) == raw(u) && raw(p) != before
    "#,
    );
}

#[test]
fn capacity_is_atomic() {
    check(
        r#"
        let a = PacketList();
        for i in 0..31 { a.push(u); }
        let rejected = false;
        try { a.extend(items); } catch { rejected = true; }
        let intact = rejected && a.len() == 31;
        a.append(p);
        rejected = false;
        try { a.append(u); } catch { rejected = true; }
        intact && rejected && a.len() == 32 && raw(a[-1]) == raw(p)
    "#,
    );
}

#[test]
fn layer_selection_preserves_duplicates_and_positions() {
    check(
        r#"
        let layers = items.getlayer("IP", #{keep_missing:true, nb:1});
        let compact = items.getlayer("ipv4", 0);
        layers[1].fields.ttl = 0;
        layers.len() == 4 && layers[0] == () && layers[2] == () && layers[3].offset == 0
            && compact.len() == 2 && compact[0].fields.ttl != 0 && layers[3].fields.ttl != 0
            && items.getlayer("IP", #{occurrence:1, keep_missing:true}) == [(),(),(),()]
            && items.getlayer("IP", #{nb:2}).is_empty()
    "#,
    );
}

#[test]
fn projection_filters_before_missing_policy() {
    check(
        r#"
        let layers = items.getlayer("UDP", #{flt:"IP"});
        let absent = items.getlayer("IP", #{keep_missing:true, lfilter: |q| !q.haslayer("IP")});
        layers.len() == 2 && layers[1].fields.dport == 9000 && absent == [(),()]
    "#,
    );
}

#[test]
fn default_reports_and_empty_results() {
    check(
        r#"
        let single = PacketList(u);
        single.hexdump() == "0000 " + u.hexdump()
            && single.nsummary() == "0000 " + u.summary() + "\n"
            && items.show(#{}) == items.show() && items.show().contains("0003 ")
            && items.show(#{filter:"TCP"}) == "" && PacketList().hexdump(0) == ""
            && PacketList().nsummary(|q| "unused") == ""
    "#,
    );
}

#[test]
fn callbacks_keep_source_indices_and_do_not_mutate_packets() {
    check(
        r#"
        let before = raw(items[1]);
        let select = |q| q.haslayer("IP");
        let label = |q| { q.set(0,"ttl",3); "selected\n" };
        let expected = "0001 selected\n0003 selected\n";
        items.nsummary(label, select) == expected && items.show(#{prn:label, filter:"IP"}) == expected
            && items.show(label, select) == expected && raw(items[1]) == before
            && items.nsummary(#{lfilter: select}) == "0001 " + p.summary() + "\n0003 " + p.summary() + "\n"
    "#,
    );
}

#[test]
fn hex_limit_is_per_packet_and_caption_does_not_replace_bytes() {
    check(
        r#"
        let short = PacketList(u).hexdump(2);
        let dump = items.hexdump(#{limit:0, filter: |q| !q.haslayer("IP"), prn: |q| "udp"});
        short.contains("00000000  00 01 ") && short.ends_with("... 6 bytes omitted\n")
            && dump == "0000 udp\n... 8 bytes omitted\n0002 udp\n... 8 bytes omitted\n"
            && PacketList(u).hexdump(4096) == PacketList(u).hexdump()
    "#,
    );
}

#[test]
fn invalid_options_fail_even_on_empty_lists() {
    for code in [
        r#"getlayer("IP", #{nb:0})"#,
        r#"getlayer("IP", #{occurrence:-1})"#,
        r#"getlayer("IP", #{nb:1,occurrence:0})"#,
        r#"getlayer("IP", #{keep_missing:1})"#,
        r#"getlayer("IP", #{filter:1})"#,
        "hexdump(-1)",
        "hexdump(4097)",
        "hexdump(#{limit:true})",
        "nsummary(#{prn:false})",
        "show(#{limit:2})",
        r#"show(#{filter:"IP",lfilter:"UDP"})"#,
        "show(#{typo:true})",
    ] {
        assert!(
            ScriptEngine::new()
                .eval(&format!("PacketList().{code}"))
                .is_err(),
            "{code}"
        );
    }
}

#[test]
fn callback_errors_are_not_silently_skipped() {
    for code in [
        "items.nsummary(|q| 1)",
        "items.show(#{filter: |q| 0})",
        "items.hexdump(|q| { throw 1; })",
        r#"items.getlayer("IP", #{filter: |q| 1})"#,
    ] {
        assert!(
            ScriptEngine::new()
                .eval(&format!("{SETUP} {code}"))
                .is_err(),
            "{code}"
        );
    }
}

#[test]
fn truncated_packet_rejection_leaves_list_intact() {
    check(
        r#"
        let before = items.hexdump();
        let failed = false;
        try { items.append(packet_hex("ipv4", "4500")); } catch (err) {
            failed = err.to_string().contains("Truncated IPv4 header");
        }
        failed && items.len() == 4 && items.hexdump() == before
    "#,
    );
}

#[test]
fn exact_budget_is_allowed() {
    let code = r#"
        let a = PacketList();
        for i in 0..32 { a.push(u); }
        let s = "x";
        for i in 0..13 { s += s; }
        s.truncate(8186);
        a.show(|q| s)
    "#;
    let value = ScriptEngine::new()
        .eval(&format!("{SETUP} {code}"))
        .unwrap();
    assert_eq!(value.into_string().unwrap().len(), 262144);
}

#[test]
fn aggregate_output_budget_includes_numbering_and_newlines() {
    let code = r#"
        let a = PacketList();
        for i in 0..32 { a.push(u); }
        let s = "x";
        for i in 0..13 { s += s; }
        a.nsummary(|q| s)
    "#;
    let err = ScriptEngine::new()
        .eval(&format!("{SETUP} {code}"))
        .unwrap_err();
    assert!(
        err.to_string().contains("PacketList output limit exceeded"),
        "{err}"
    );
}
