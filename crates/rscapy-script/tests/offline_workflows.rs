use rscapy_script::interactive_runtime::{InteractiveRuntime, MAX_OUTPUT};

fn ok(rt: &mut InteractiveRuntime, source: &str) -> String {
    let result = rt.submit(source);
    assert!(result.success, "{source}: {}", result.output);
    assert!(!rt.network_armed());
    result.output
}
fn check(rt: &mut InteractiveRuntime, source: &str) {
    assert_eq!(ok(rt, source).trim(), "true", "{source}");
}
fn reject(rt: &mut InteractiveRuntime, source: &str) {
    assert!(!rt.submit(source).success, "{source}");
    assert!(!rt.network_armed());
}

#[test]
fn edit_tagged_ip_keeps_padding_and_history() {
    let mut rt = InteractiveRuntime::new();
    ok(
        &mut rt,
        r#"let prefix=hex_bytes("020000000001020000000002810000010800"); let wire=raw(IP()/UDP(9000)/Raw("Hi")); let padding=hex_bytes("00aabbcc"); let p=packet("Ether",prefix+wire+padding); let before=raw(p);"#,
    );
    check(
        &mut rt,
        r#"p.set("IP","ttl",20); p.setfieldval("UDP","sport",1234); p.get("ttl")==20 && p.get("UDP","sport")==1234 && slice_bytes(p,0,18)==prefix && p.slice_bytes(48,4)==padding && p.show().contains("TRANSPORT_CHECKSUM_VALID")"#,
    );
    for code in [
        "p.set(1,\"ttl\",4)",
        "p.set(2,\"ttl\",256)",
        "p.set(3,\"sport\",-1)",
        "p.set(\"IP\",\"len\",2)",
        "p.get(\"_bytes\")",
    ] {
        reject(&mut rt, code);
    }
    check(
        &mut rt,
        "p.undo() && p.undo() && raw(p)==before && p.original==before",
    );
    check(
        &mut rt,
        "p.replace(28,2,blob(2)); p.normalize(); raw(p)==before",
    );
}

#[test]
fn extension_repair_and_aliases_on_ethernet() {
    let mut rt = InteractiveRuntime::new();
    ok(
        &mut rt,
        r#"let p=(Ether()/IPv6()/UDP(9000)/Raw("Hi")).build(); let old=raw(p);"#,
    );
    check(
        &mut rt,
        r#"p.set("hlim",11); p.getfieldval("IPv6","hlim")==11 && p.undo() && raw(p)==old"#,
    );
    check(
        &mut rt,
        r#"p.add_extension("IPv6ExtHdrDestOpt"); p.add_extension("IPv6ExtHdrHopByHop"); p.length==old.len()+16 && p.show().contains("TRANSPORT_CHECKSUM_VALID")"#,
    );
    for code in [
        r#"p.add_extension("hop")"#,
        r#"p.add_extension("unknown")"#,
        "p.remove_extension(-1)",
        "p.remove_extension(2)",
    ] {
        reject(&mut rt, code);
    }
    check(
        &mut rt,
        "p.remove_extension(1); p.remove_extension(0); raw(p)==old",
    );
    check(
        &mut rt,
        r#"let t=(IPv6()/TCP(443)/Raw("Hi")).build(); let original=raw(t); t.replace(56,2,blob(2)); t.resolve(); raw(t)==original"#,
    );
}

#[test]
fn tcp_matches_ack_sequence_not_just_ports() {
    let mut rt = InteractiveRuntime::new();
    ok(
        &mut rt,
        r#"let outward=IP("192.0.2.1","192.0.2.2"); let inward=IP("192.0.2.2","192.0.2.1");
        let q=(outward/TCP(#{sport:50000,dport:443,seq:4294967295,flags:"S"})).build();
        let a=(inward/TCP(#{sport:443,dport:50000,ack:0,flags:"SA"})).build();
        let wrong=a.copy(); wrong.set(1,"ack",1); let short=packet("IP",slice_bytes(a,0,20));
        let list=PacketList([short,wrong,a,a]);"#,
    );
    check(
        &mut rt,
        "answers(a,q) && !answers(wrong,q) && !answers(q,a) && raw(sr1_memory(q,list))==raw(a)",
    );
    check(
        &mut rt,
        "let matches=sr_memory(q,list); matches.answered==2 && matches.unmatched==1 && matches.invalid==1 && matches.responses().length==2",
    );
    reject(&mut rt, "sr_memory(short,list)");
    check(&mut rt, "sr1_memory(q,PacketList([wrong,short]))==()");
}

#[test]
fn echo_and_tagged_ipv6_matching_are_scoped() {
    let mut rt = InteractiveRuntime::new();
    check(
        &mut rt,
        r#"let h="6000000000083a40"; let a=repr_hex(ipv6_bytes("2001:db8::1")); let b=repr_hex(ipv6_bytes("2001:db8::2"));
        let echo=packet_hex("IPv6",h+a+b+"8000000012340001");
        let response=packet_hex("IPv6",h+b+a+"8100000012340001");
        let wrong=response.copy(); wrong.replace(44,2,blob(2));
        answers(response,echo) && !answers(echo,response) && !answers(wrong,echo)"#,
    );
    check(
        &mut rt,
        r#"let q=packet_hex("IP","4500001c0000000040010000c0000201c00002020800000012340001"); let r=packet_hex("IP","4500001c0000000040010000c0000202c00002010000000012340001"); let bad=r.copy(); bad.replace(27,1,blob(1,2)); answers(r,q) && !answers(q,r) && !answers(bad,q)"#,
    );
    check(
        &mut rt,
        r#"let prefix=hex_bytes("0200000000010200000000028100000186dd"); let request=packet("Ether",prefix+raw(IPv6("2001:db8::1","2001:db8::2")/UDP(1234,9000))); let reply=packet("Ether",prefix+raw(IPv6("2001:db8::2","2001:db8::1")/UDP(9000,1234))); reply.add_extension("hop"); let other=reply.copy(); other.replace(15,1,blob(1,2)); answers(reply,request) && !answers(other,request)"#,
    );
}

#[test]
fn offline_sniff_has_no_live_fallback_and_collects_only_once() {
    let mut rt = InteractiveRuntime::new();
    ok(
        &mut rt,
        "let p=(IP()/UDP(9000)).build(); let q=(IP()/UDP(8000)).build(); let list=PacketList([p,q,p]);",
    );
    check(
        &mut rt,
        r#"let a=sniff(#{offline:list,lfilter:|x| x.get("dport")==9000,count:1}); a.length==1 && raw(a[0])==raw(p) && sniff(#{offline:q}).length==1"#,
    );
    check(
        &mut rt,
        r#"sniff_start(#{offline:[p,q]}); sniff_status()=="Completed" && !sniff_cancel()"#,
    );
    for call in [
        "sniff_start(#{offline:p})",
        "sniff_collect(-1)",
        "sniff_collect(999999999)",
    ] {
        reject(&mut rt, call);
    }
    check(
        &mut rt,
        r#"let c=sniff_collect(0); c.length==2 && raw(c[1])==raw(q) && sniff_status()=="Idle""#,
    );
    for call in [
        "sniff_collect()",
        "sniff(#{offline:[p,42]})",
        "sniff(#{offline:list,count:0})",
        "sniff_start(#{offline:p,prn:|x| sniff_collect()})",
        r#"sniff(#{iface:"lo", timeout_ms:1})"#,
    ] {
        reject(&mut rt, call);
    }
    check(
        &mut rt,
        r#"let s=AsyncSniffer(#{offline:list,stop_filter:|x| x.get("dport")==8000}); s.start(); s.join(0).length==2 && s.stop(false).length==2 && s.count==2 && sniff_status()=="Idle""#,
    );
}

#[test]
fn println_respects_interactive_sink_and_unicode_limit() {
    let mut rt = InteractiveRuntime::new();
    assert_eq!(
        ok(
            &mut rt,
            "println(); println(1.25); println([1,2]); println(true);"
        ),
        "\n1.25\n[1, 2]\ntrue\n"
    );
    let s = ok(
        &mut rt,
        &format!("for i in 0..10 {{println(\"{}\");}}", "é".repeat(15000)),
    );
    assert!(s.len() <= MAX_OUTPUT && s.ends_with("[Output truncated]\n"));
}

#[test]
fn lookups_reject_invalid_names_before_access() {
    let mut rt = InteractiveRuntime::new();
    for name in ["", "..", "any", "../lo", "abc/def", "0123456789012345"] {
        for f in ["get_if_addr", "get_if_hwaddr"] {
            reject(&mut rt, &format!("{f}({name:?})"));
        }
    }
}

#[test]
fn standalone_replay_slots_are_isolated_and_never_grant_live_access() {
    use rscapy_script::evaluator::ScriptEngine;
    let mut a = ScriptEngine::new();
    let mut b = ScriptEngine::new();
    let _ = a
        .eval("let p=(IP()/UDP()).build(); sniff_start(#{offline:p});")
        .unwrap();
    assert!(b.eval("sniff_collect(0)").is_err());
    assert!(a.eval("sniff_collect(2001)").is_err());
    assert!(
        a.eval("raw(sniff_collect(0)[0])==raw(p)")
            .unwrap()
            .as_bool()
            .unwrap()
    );
    assert!(a.eval("sniff_collect()").is_err());
    for engine in [&mut a, &mut b] {
        let error = engine.eval(r#"sniff_start("lo","",1,1)"#).unwrap_err();
        assert!(error.contains("Live capture disabled"));
    }
}

#[test]
fn malformed_tcp_controls_and_options_do_not_match() {
    let mut rt = InteractiveRuntime::new();
    ok(
        &mut rt,
        r#"let q=(IP()/TCP(#{sport:1,dport:2,flags:"S",seq:8})).build();
    let good=(IP()/TCP(#{sport:2,dport:1,flags:"SA",ack:9})).build();
    let bad=good.copy(); bad.replace(33,1,hex_bytes("17"));
    let opt=(IP()/TCP(#{sport:2,dport:1,flags:"SA",ack:9})/Raw(hex_bytes("02050000"))).build();
    opt.replace(32,1,hex_bytes("60"));"#,
    );
    reject(&mut rt, "answers(bad,q)");
    reject(&mut rt, "answers(opt,q)");
    check(
        &mut rt,
        "let candidates=PacketList([bad,opt,good]); sr_memory(q,candidates).invalid==2 && raw(sr1_memory(q,candidates))==raw(good)",
    );
    reject(&mut rt, r#"q.add_extension("IPv6ExtHdrHopByHop")"#);
    check(&mut rt, "!q.modified && !q.undo()");
}

#[cfg(target_os = "linux")]
#[test]
fn loopback_queries_are_read_only() {
    let mut rt = InteractiveRuntime::new();
    check(&mut rt, r#"get_if_hwaddr("lo")=="00:00:00:00:00:00""#);
    // An isolated network namespace may have no assigned IPv4 address.
    if let Ok(addr) = rscapy_io::interface::ipv4_address("lo") {
        assert!(addr.parse::<std::net::Ipv4Addr>().unwrap().is_loopback());
        check(&mut rt, r#"get_if_addr("lo").starts_with("127.")"#);
    } else {
        reject(&mut rt, r#"get_if_addr("lo")"#);
    }
}
