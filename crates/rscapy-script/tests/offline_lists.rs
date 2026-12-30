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

#[test]
fn scheduled_replay_produces_an_exportable_virtual_capture() {
    let mut rt = fixture();
    for check in [
        r#"let r=sendpfast(PacketList([a,b]),#{pps:3,count:2,parse_results:true});
           r.count==4 && r.bytes==168 && r.duration_us==1000000 &&
           r.capture[0].time_micros==0 && r.capture[1].time_micros==333333 &&
           r.capture[2].time_micros==666666 && r.capture[3].time_micros==1000000 &&
           raw(r.capture[2])==raw(a) && raw(r.capture[3])==raw(b)"#,
        "let r=sendpfast(PacketList([a,b,a]),#{mbps:2}); r[2].time_micros==336",
        r#"let r=sendpfast(a,#{pps:4,count:3});
           let s=sendpfast(PacketList(r),#{realtime:true});
           let t=sendpfast(PacketList([r[1],r[2]]),#{realtime:true});
           s[2].time_micros==500000 && raw(s[1])==raw(a) &&
           t[0].time_micros==0 && t[1].time_micros==250000"#,
        "sendpfast(full,#{pps:1})[31].time_micros==31000000",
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
fn bridge_separates_originals_from_transformed_and_dropped_frames() {
    let mut rt = fixture();
    for check in [
        r#"let r=bridge_and_sniff(PacketList([a,b]),b,#{xfrm12: |x| { x.set(1,"ttl",7); x },xfrm21:|x| false});
           r.count==3 && r.dropped==1 && r.to_left.is_empty() && r.to_right.len()==2 &&
           r.to_right[0].get(1,"ttl")==7 && raw(r.captured[0])==raw(a) &&
           r.captured[0].get(1,"ttl")!=7 && raw(r.captured[1])==raw(b)"#,
        r#"let r=bridge_and_sniff(PacketList([a,a]),b,#{lfilter:|x| raw(x)==raw(b),xfrm21:|x| true});
           r.count==1 && r.filtered==2 && r.to_right.is_empty() && raw(r.to_left[0])==raw(b)"#,
        "let r=bridge_and_sniff(PacketList([a,b]),b,#{store:false,count:2}); r.captured.is_empty() && r.to_left.len()==1 && r.to_right.len()==1",
        "let r=bridge_and_sniff(a,b,#{stop_filter:|x| true,xfrm12:|x| ()}); r.count==1 && r.dropped==1 && r.to_left.is_empty()",
        r#"let inspected=[];
           let r=bridge_and_sniff(a,b,#{prn:|p| {inspected.push(p.get(2,"sport"));},store:false,xfrm21:|p| false});
           inspected==[1,2] && r.count==2 && r.dropped==1 && r.captured.is_empty()"#,
        r#"let seen=false;
           try {bridge_and_sniff(a,p,#{prn:|x| {seen=true;}});} catch(e) {}
           !seen"#,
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
fn rejects_ambiguous_rates_bad_transformations_and_overflow() {
    let mut rt = fixture();
    for bad in [
        "sendpfast(PacketList(),#{})",
        "sendpfast(a,#{pps:0})",
        "sendpfast(a,#{pps:1000001})",
        "sendpfast(a,#{mbps:-1})",
        "sendpfast(a,#{pps:1,mbps:1})",
        "sendpfast(a,#{realtime:true,pps:1})",
        "sendpfast(a,#{realtime:true,count:2})",
        "sendpfast(a,#{count:0})",
        "sendpfast(full,#{count:2})",
        "sendpfast(p,#{pps:1})",
        "sendpfast(a,#{iface:\"test0\"})",
        "sendpfast(a,#{parse_results:1})",
        "let l=sendpfast(a,#{count:2,pps:1}); sendpfast(PacketList([l[1],l[0]]),#{realtime:true})",
        "bridge_and_sniff(full,a,#{count:1})",
        "bridge_and_sniff(a,b,#{count:-1})",
        "bridge_and_sniff(p,b,#{})",
        "bridge_and_sniff(a,b,#{xfrm12:|x| p})",
        "bridge_and_sniff(a,b,#{xfrm21:|x| 42})",
        "bridge_and_sniff(a,b,#{lfilter:|x| 1})",
        "bridge_and_sniff(a,b,#{stop_filter:|x| { throw 42; }})",
        "bridge_and_sniff(a,b,#{iface:\"test0\"})",
    ] {
        assert!(!rt.submit(&format!("{{ {bad} }}")).success, "{bad}");
        assert!(!rt.network_armed());
    }
}
