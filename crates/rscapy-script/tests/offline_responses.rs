use rscapy_script::interactive_runtime::InteractiveRuntime;

fn fixture() -> InteractiveRuntime {
    let mut rt = InteractiveRuntime::with_scapy_views();
    let setup = rt.submit(
        r#"
        let p=packet_hex("ipv4","4500001e000000004011f6cbc0000201c0000202c0002328000a50444869");
        let items=PacketList([p,p]);
        let reply=ipv4_udp("192.0.2.2","192.0.2.1",9000,49152,blob(0));
        let a=build(Ether()/IP("192.0.2.1","192.0.2.2")/UDP(1,2));
        let b=build(Ether()/IP("192.0.2.2","192.0.2.1")/UDP(2,1));
    "#,
    );
    assert!(setup.success, "{}", setup.output);
    rt
}

#[test]
fn offline_contracts() {
    let mut rt = fixture();
    for check in [
        "sr(p,PacketList(reply)).answered==1",
        "raw(sr1(p,PacketList(reply)))==raw(reply)",
        "srp(a,PacketList(b)).answered==1",
        "raw(srp1(a,PacketList(b)))==raw(b)",
        "let r=srloop(p,[items,PacketList(reply)]); r[0].answered==0 && r[1].answered==1",
        "let r=srploop(a,[PacketList(b),PacketList()]); r[0].answered==1 && r[1].answered==0",
        "let r=sr(PacketList([reply,p]),PacketList(reply)); r.len()==2 && r[0].unmatched==1 && r[1].answered==1",
        "srp(PacketList([a,a]),PacketList(b))[1].answered==1",
        "sr1(p,items)==() && srp1(a,PacketList())==()",
        r#"let q=reply.copy(); q.set(0,"ttl",8); let l=PacketList([p,reply,q]); raw(sr1(p,l))==raw(reply) && raw(sr(p,l).responses()[1])==raw(q)"#,
        "let bad=p.remove_bytes(28,1); let l=PacketList([bad,reply]); sr(p,l).invalid==1 && raw(sr1(p,l))==raw(reply)",
        "let l=[]; for i in 0..32 { l.push(PacketList()); } srloop(p,l).len()==32",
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
fn rejects_implicit_or_invalid_inputs() {
    let mut rt = fixture();
    for call in [
        "sr(p)",
        "srp(a)",
        "sr1(a,items)",
        "srp1(p,items)",
        "sr(PacketList(),items)",
        "sr(PacketList([p,a]),items)",
        "sr1(items,items)",
        "sr(p.remove_bytes(28,1),items)",
        "srloop(p,[])",
        "srploop(a,[items,1])",
        "srloop(p,2)",
        "sr(p,#{memory:false})",
        "let l=[]; for i in 0..33 { l.push(PacketList()); } srloop(p,l)",
    ] {
        let result = rt.submit(&format!("{{ {call} }}"));
        assert!(!result.success, "{call}: {}", result.output);
        assert!(!rt.network_armed());
    }
}
