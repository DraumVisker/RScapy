use rscapy_script::interactive_runtime::InteractiveRuntime;

fn fixture() -> InteractiveRuntime {
    let mut rt = InteractiveRuntime::with_scapy_views();
    let setup = rt.submit(
        r#"
        let a=build(Ether()/IP("192.0.2.1","192.0.2.2")/UDP(1,2));
        let b=build(Ether()/IP("192.0.2.2","192.0.2.1")/UDP(2,1));
        let p=ipv4_udp("192.0.2.1","192.0.2.2",1,2,blob(0));
        let full=PacketList();
        for i in 0..32 { full.push(a); }
        "#,
    );
    assert!(setup.success, "{}", setup.output);
    rt
}

#[test]
fn memory_lists_preserve_bytes_order_and_multiplicity() {
    let mut rt = fixture();
    for check in [
        "sendpfast(PacketList()).is_empty()",
        "bridge_and_sniff(PacketList(),PacketList()).is_empty()",
        "let l=PacketList([a,b,a]); let r=sendpfast(l); r.len()==3 && raw(r[0])==raw(a) && raw(r[1])==raw(b) && raw(r[2])==raw(a) && l.len()==3",
        "let r=bridge_and_sniff(PacketList([a,b]),PacketList([b,a,b])); r.len()==5 && raw(r[0])==raw(a) && raw(r[1])==raw(b) && raw(r[2])==raw(b) && raw(r[3])==raw(a) && raw(r[4])==raw(b)",
        "let r=bridge_and_sniff(PacketList([a,a]),PacketList(b)); raw(r[1])==raw(b) && raw(r[2])==raw(a)",
        "sendpfast(full).len()==32",
        "bridge_and_sniff(PacketList(),full).len()==32",
        "let l=full.copy(); l.remove(0); let r=bridge_and_sniff(l,PacketList(b)); r.len()==32 && raw(r[1])==raw(b)",
    ] {
        let result = rt.submit(&format!("{{ {check} }}"));
        assert!(
            result.success && result.output.trim() == "true",
            "{check}: {}",
            result.output
        );
        assert!(!rt.network_armed());
    }
}

#[test]
fn rejects_overflow_non_ethernet_and_unsupported_forms() {
    let mut rt = fixture();
    for call in [
        "bridge_and_sniff(full,PacketList(a))",
        "bridge_and_sniff(PacketList(b),full)",
        "sendpfast(PacketList([a,p]))",
        "bridge_and_sniff(PacketList(p),PacketList(a))",
        "bridge_and_sniff(PacketList(a),PacketList([b,p]))",
        "sendpfast(a)",
        "sendpfast([a])",
        "sendpfast(PacketList(a),42)",
        "bridge_and_sniff(PacketList(a))",
        "bridge_and_sniff(PacketList(a),[b])",
    ] {
        let result = rt.submit(call);
        assert!(!result.success, "{call}: {}", result.output);
        assert!(!rt.network_armed());
    }
}
