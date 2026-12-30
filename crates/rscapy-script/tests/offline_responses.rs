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

#[test]
fn paired_exchanges_consume_candidates_and_retain_unanswered_requests() {
    let mut rt = fixture();
    for check in [
        r#"let q=p.copy(); q.set(0,"ttl",11);
           let r=sr(PacketList([p,q]),#{offline:reply});
           r.answered.len()==1 && raw(r.answered[0][0])==raw(p) &&
           raw(r.answered[0][1])==raw(reply) && raw(r.unanswered[0])==raw(q)"#,
        r#"let bad=p.remove_bytes(28,1);
           let r=sr(p,#{offline:PacketList([p,bad,reply,reply])});
           r.answered.len()==1 && r.unanswered.is_empty() && r.unmatched.len()==2 &&
           raw(r.unmatched[0])==raw(p) && raw(r.unmatched[1])==raw(reply) &&
           raw(r.invalid[0])==raw(bad)"#,
        r#"let r=srp(PacketList([a,a]),#{offline:PacketList([b,b,b]),multi:true});
           r.answered.len()==3 && r.unanswered.is_empty() && r.unmatched.is_empty()"#,
        r#"let q=p.copy(); q.set(0,"ttl",11);
           let r=sr(PacketList([p,q]),#{offline:PacketList([reply,reply,reply]),multi:true});
           raw(r.answered[0][0])==raw(p) && raw(r.answered[1][0])==raw(q) &&
           raw(r.answered[2][0])==raw(p) && r.unanswered.is_empty()"#,
        r#"let q=IP("192.0.2.1","192.0.2.2")/UDP(49152,9000)/Raw("Hi");
           raw(sr1(q,#{offline:PacketList([p,reply])}))==raw(reply)"#,
        "sr1(p,#{offline:PacketList()})==() && srp1(a,#{offline:a})==()",
        "let r=srloop(p,#{offline:[items,reply]}); r[0].unanswered.len()==1 && r[1].answered.len()==1",
        "let r=srploop(a,#{offline:b,count:3}); r.len()==3 && raw(r[2].answered[0][1])==raw(b)",
        r#"let q=Ether()/ARP(#{psrc:"192.0.2.1",pdst:"192.0.2.2"});
           let x=Ether()/ARP(#{op:2,psrc:"192.0.2.2",pdst:"192.0.2.1",hwsrc:"02:00:00:00:00:02",hwdst:"02:00:00:00:00:01"});
           let y=Ether()/ARP(#{op:2,psrc:"192.0.2.2",pdst:"192.0.2.1",hwdst:"02:00:00:00:00:03"});
           srp1(q,#{offline:y})==() && raw(srp1(q,#{offline:x}))==raw(build(x))"#,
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
fn tagged_arp_checks_addresses_format_and_vlan_before_matching() {
    let mut rt = fixture();
    let result = rt.submit(
        r#"
        let q=packet_hex("Ether","ffffffffffff0200000000018100006408060001080006040001020000000001c0000201000000000000c0000202");
        let a=packet_hex("Ether","0200000000010200000000028100006408060001080006040002020000000002c0000202020000000001c0000201");
        let padded=packet("Ether",raw(a)+blob(14));
        let vlan=a.replace_bytes(15,1,blob(1,101));
        let width=a.replace_bytes(22,1,blob(1,4));
        let opcode=a.replace_bytes(25,1,blob(1,3));
        let candidates=PacketList([opcode,width,vlan,padded]);
        let r=srp(q,#{offline:candidates});
        r.answered.len()==1 && raw(r.answered[0][1])==raw(padded) &&
        r.invalid.len()==2 && raw(r.invalid[0])==raw(opcode) && raw(r.invalid[1])==raw(width) &&
        r.unmatched.len()==1 && raw(r.unmatched[0])==raw(vlan) &&
        raw(srp1(q,#{offline:candidates}))==raw(padded) && answers(a,q) && !answers(q,a)
        "#,
    );
    assert!(
        result.success && result.output.trim() == "true",
        "{}",
        result.output
    );
    assert!(!rt.submit("srp(width,#{offline:a})").success);
    assert!(!rt.network_armed());
}

#[test]
fn truncated_capture_keeps_metadata_but_cannot_be_forwarded() {
    use rscapy_pcap::{collection::CaptureCollection, reader::CaptureRecord};

    let mut engine = rhai::Engine::new();
    rscapy_script::packet_api::register(&mut engine);
    let data = engine
        .eval::<rhai::Blob>(r#"raw(Ether()/IP("192.0.2.2","192.0.2.1")/UDP(2,1))"#)
        .unwrap();
    // Both headers decode, but only the second record contains the entire wire image.
    let mut capture = CaptureCollection::default();
    for (seconds, original_length) in [(1, 60), (2, 42)] {
        capture
            .push(CaptureRecord {
                seconds,
                microseconds: 100,
                link_type: 1,
                captured_length: 42,
                original_length,
                data: data.clone(),
            })
            .unwrap();
    }
    let mut scope = rhai::Scope::new();
    scope.push("cap", capture);
    let script = r#"
        let q=Ether()/IP("192.0.2.1","192.0.2.2")/UDP(1,2);
        let r=srp(q,#{offline:cap});
        r.invalid.len()==1 && r.invalid[0].wirelen==60 &&
        r.invalid[0].time_micros==1000100 && raw(r.invalid[0])==raw(cap[0]) &&
        r.answered.len()==1 && srp1(q,#{offline:cap}).time_micros==2000100
    "#;
    assert!(engine.eval_with_scope::<bool>(&mut scope, script).unwrap());
    for call in [
        "srp(cap,#{offline:q})",
        "sendpfast(cap,#{})",
        "bridge_and_sniff(q,cap,#{count:1})",
    ] {
        let err = engine.run_with_scope(&mut scope, call).unwrap_err();
        assert!(
            err.to_string().contains("truncated capture"),
            "{call}: {err}"
        );
    }
}

#[test]
fn paired_exchanges_enforce_layers_options_and_total_work() {
    let mut rt = fixture();
    for bad in [
        "sr(p,#{})",
        "sr(p,#{offline:reply,iface:\"test0\"})",
        "srp(a,#{offline:b,multi:1})",
        "sr1(p,#{offline:reply,multi:true})",
        "sr1(items,#{offline:reply})",
        "sr(p,#{offline:123})",
        "srp(p,#{offline:b})",
        "srp(PacketList(),#{offline:b})",
        "srloop(p,#{offline:[]})",
        "srloop(p,#{offline:[reply,1]})",
        "srloop(p,#{offline:[reply],count:2})",
        "srloop(p,#{offline:reply,count:0})",
        "srploop(a,#{offline:b,count:33})",
        "srloop(items,#{offline:reply,count:17})",
        "srloop(p,#{offline:items,count:17})",
    ] {
        assert!(!rt.submit(bad).success, "{bad}");
        assert!(!rt.network_armed());
    }
    let r = rt.submit("srloop(p,#{offline:reply,count:32}).len()==32");
    assert!(r.success && r.output.trim() == "true", "{}", r.output);
    let r = rt.submit("let full=PacketList(); for i in 0..32 {full.push(reply);} srloop(p,#{offline:[full,PacketList()]}).len()==2");
    assert!(r.success && r.output.trim() == "true", "{}", r.output);
    assert!(!rt.submit("srloop(p,#{offline:[full,reply]})").success);
}
