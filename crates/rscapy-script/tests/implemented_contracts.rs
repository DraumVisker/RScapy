//! The implemented registry is not an upstream compatibility score. Each row
//! must execute an assertion, not just find a name in help or autocomplete.
use rscapy_core::api_registry::ApiStatus;
use rscapy_pcap::ngwriter::PcapNgWriter;
use rscapy_script::{api_inventory, interactive_runtime::InteractiveRuntime};
use std::{collections::BTreeSet, fs::File};

// Synthetic reference: IP(src="192.0.2.1", dst="192.0.2.2", id=0) /
// UDP(sport=49152, dport=9000) / Raw(b"Hi"), serialized by Scapy 2.8.0.
const HEX: &str = "4500001e000000004011f6cbc0000201c0000202c0002328000a50444869";

// Shared operation names, including properties and delegated list methods.
// Compare values for the described input, not Python object identity.
const SHARED: &[(&str, &str)] = &[
    ("AsyncSniffer.count", "s.count == 2"),
    (
        "AsyncSniffer.results",
        "s.results.length == 2 && raw(s.results[1]) == wire",
    ),
    ("AsyncSniffer.running", "!s.running"),
    (
        "Packet.original",
        "let q=p.copy(); q.set(0,\"ttl\",9); p.original==wire && raw(q)!=p.original",
    ),
    ("Packet.time", "p.time == 1.125"),
    ("Packet.wirelen", "p.wirelen == 30"),
    (
        "PacketList.clear",
        "let l=items.copy(); l.clear(); l.length==0 && items.length==2",
    ),
    (
        "PacketList.filter",
        "items.filter(|x| x.time > 2.0).length==1 && items.filter(|x| false).length==0",
    ),
    (
        "PacketList.remove",
        "let l=items.copy(); l.remove(p); l.length==1 && l[0].time==2.125",
    ),
    ("bytes_hex", r#"bytes_hex("é")==hex_bytes("63336139")"#),
    ("chexdump", r#"chexdump("Hi",true)=="0x48, 0x69""#),
    (
        "copy",
        r#"let q=copy(p); q.set(0,"ttl",3); raw(q)!=wire && raw(p)==wire && q.time==p.time"#,
    ),
    (
        "der2pem",
        r#"der2pem(hex_bytes("616263"))=="-----BEGIN UNKNOWN-----\nYWJj\n-----END UNKNOWN-----\n""#,
    ),
    (
        "fletcher16_checkbytes",
        r#"fletcher16_checkbytes(wire,9)==hex_bytes("3c6f")"#,
    ),
    ("fletcher16_checksum", "fletcher16_checksum(wire)==3164"),
    (
        "haslayer",
        r#"p.haslayer("IP") && p.haslayer("UDP") && p.haslayer("Raw") && !p.haslayer("TCP")"#,
    ),
    ("hex_bytes", r#"hex_bytes("4869")==p.slice_bytes(28,2)"#),
    (
        "hexdiff",
        r#"hexdiff("hi","ho")=="0000        68 69                                              hi\n     0000   68 6F                                              ho""#,
    ),
    (
        "hexdump",
        r#"hexdump("Hi")=="0000  48 69                                            Hi""#,
    ),
    ("hexstr", r#"hexstr("Hi")=="48 69  Hi""#),
    ("layers", r#"p.layers()==["IP","UDP","Raw"]"#),
    (
        "linehexdump",
        r#"linehexdump("Hi",false,true,true)=="48 69""#,
    ),
    (
        "pem2der",
        r#"pem2der("-----BEGIN UNKNOWN-----\nYWJj\n-----END UNKNOWN-----\n")==hex_bytes("616263")"#,
    ),
    ("raw", "raw(p)==wire"),
    (
        "remove_payload",
        r#"let q=p.copy(); q.remove_payload(); repr_hex(raw(q))=="4500001e000000004011f6cbc0000201c0000202""#,
    ),
    ("repr_hex", "repr_hex(wire)==hexadecimal"),
    (
        "show",
        r####"p.show().starts_with("###[ IP ]###\n  version   = 4\n") && p.show().ends_with("load      = b'Hi'\n")"####,
    ),
    (
        "summary",
        r#"p.summary()=="IP / UDP 192.0.2.1:49152 > 192.0.2.2:cslistener / Raw""#,
    ),
];

// The result depends on local providers / installed commands, not a fixture.
const LOCAL: &[(&str, &str)] = &[
    (
        "wireshark",
        r#"let denied=0; for source in [p,items,cap,input] { try { wireshark(source); } catch(e) { if e.to_string().contains("one-shot host authorization") {denied+=1;} } } denied==4"#,
    ),
    (
        "get_if_addr",
        r#"let denied=false; try { get_if_addr("../lo"); } catch (e) { denied=e.to_string().contains("Invalid concrete interface name"); } denied"#,
    ),
    (
        "get_if_hwaddr",
        r#"let denied=false; try { get_if_hwaddr("../lo"); } catch (e) { denied=e.to_string().contains("Invalid concrete interface name"); } denied"#,
    ),
    (
        "get_if_list",
        r#"let names=get_if_list(); let valid=type_of(names)=="array"; for n in names { valid=valid && type_of(n)=="string" && n.len()>0; } valid"#,
    ),
    (
        "lsc",
        r#"lsc().contains("hexdump               : ") && lsc().contains("sendpfast             : ")"#,
    ),
];

// Native extensions and alternative spellings, not upstream API names.
const NATIVE: &[(&str, &str)] = &[
    (
        "load_layer",
        r#"let h=load_layer("udp"); let b=hex_bytes("c000232800080000"); packet_draft(b,h).build_wire("manual",h)==b"#,
    ),
    (
        "load_contrib",
        r#"let h=load_contrib("demo",[["kind",4],["code",12]]); let b=packet_draft(#{kind:10,code:291},h).build_wire("manual",h); b==hex_bytes("a123") && packet_draft(b,h).build_wire("manual",h)==b"#,
    ),
    (
        "fuzz",
        r#"let stack=IP()/UDP(9000)/Raw("abc"); let before=stack.hexstr(); let b=raw(fuzz(stack,42)); b==raw(fuzz(stack,42)) && b!=raw(fuzz(stack,43)) && b[22]==35 && b[23]==40 && b.len()==31 && b[28]==97 && b[29]==98 && b[30]==99 && stack.hexstr()==before"#,
    ),
    ("AsyncSniffer.status", r#"s.status()=="Completed""#),
    (
        "CaptureCollection.summary",
        r#"cap.summary().contains("Capture: 2 packets | 60 captured bytes")"#,
    ),
    (
        "Packet.dissection",
        r#"p.dissection().contains("Packet dissection: 30 bytes")"#,
    ),
    (
        "Packet.graph",
        r#"p.graph().contains("Raw  |  offset 28  |  2 B")"#,
    ),
    // LINKTYPE_RAW 101 on disk is DLT_RAW 12 on Linux libpcap.
    ("Packet.link_type", "p.link_type==12 || p.link_type==101"),
    ("Packet.time_micros", "p.time_micros==1125000"),
    (
        "PacketDraft",
        r#"PacketDraft().summary().starts_with("Draft | 0 layers")"#,
    ),
    (
        "PacketList.bandwidth",
        r#"items.bandwidth(1000).contains("30 30")"#,
    ),
    ("PacketList.get", "items.get(1).time==2.125"),
    (
        "PacketList.histogram",
        r#"items.histogram(16).contains("16-31")"#,
    ),
    (
        "PacketList.protocols",
        r#"items.protocols().to_lower().contains("udp")"#,
    ),
    (
        "PacketList.push",
        "let l=PacketList(); l.push(p); l.length==1 && raw(l[0])==wire",
    ),
    ("PacketList.slice", "items.slice((),(),-1)[0].time==2.125"),
    (
        "PacketList.timeline",
        r#"items.timeline().contains("+1000000 us")"#,
    ),
    (
        "ResponseSet.responses",
        r#"let q=ipv4_udp("192.0.2.2","192.0.2.1",9000,49152,blob(0)); let replies=sr_memory(p,PacketList([p,q])).responses(); replies.length==1 && raw(replies[0])==raw(q)"#,
    ),
    ("api_counts", r#"api_counts().contains("Implemented: ")"#),
    (
        "api_inventory",
        r#"api_inventory().contains("raw | implemented")"#,
    ),
    ("api_status", r#"api_status("raw")=="implemented""#),
    (
        "clone",
        r#"let q=clone(p); q.set(0,"ttl",5); raw(q)!=wire && raw(p)==wire"#,
    ),
    ("complete", r#"complete("hexstr")==["hexstr"]"#),
    ("help", r#"help("raw").contains("Status: implemented")"#),
    (
        "ipv4_bytes",
        r#"ipv4_bytes("192.0.2.1")==hex_bytes("c0000201")"#,
    ),
    (
        "ipv4_udp",
        r#"raw(ipv4_udp("192.0.2.1","192.0.2.2",49152,9000,hex_bytes("4869")))==wire"#,
    ),
    (
        "ipv6_bytes",
        r#"ipv6_bytes("2001:db8::1")==hex_bytes("20010db8000000000000000000000001")"#,
    ),
    (
        "layer_bytes",
        r#"layer_bytes(p,1)==hex_bytes("c0002328000a5044")"#,
    ),
    ("packet", r#"raw(packet("IP",wire))==wire"#),
    ("packet_hex", r#"raw(packet_hex("IP",hexadecimal))==wire"#),
    (
        "payload_of",
        r#"p.payload_of(1).fields.load==hex_bytes("4869")"#,
    ),
    ("print", r#"print("fixture"); true"#),
    ("protocol_info", r#"protocol_info("ipv4").contains("ttl")"#),
    (
        "redo",
        r#"let q=p.copy(); q.set(0,"ttl",8); q.undo() && q.redo() && q.get(0,"ttl")==8"#,
    ),
    (
        "remove_layer",
        r#"let d=packet_draft(p); d.remove_layer(1); d.summary().contains("1 layers")"#,
    ),
    (
        "replace",
        r#"let q=p.copy(); q.replace(28,2,hex_bytes("6162")); q.slice_bytes(28,2)==hex_bytes("6162") && q.original==wire"#,
    ),
    (
        "reset",
        r#"let q=p.copy(); q.set(0,"ttl",9); q.reset(); raw(q)==wire && !q.modified"#,
    ),
    (
        "send_memory",
        r#"send_memory(p).contains("MEMORY - no network transmission")"#,
    ),
    ("send_preview", r#"send_preview(p).contains("Packets: 0")"#),
    ("send_status", r#"send_status()=="Idle""#),
    (
        "set_payload",
        r#"let d=PacketDraft(); d.add_layer("IP"); d.add_layer("UDP"); d.set_payload("Hi"); raw(d.build()).len()==30"#,
    ),
    ("slice_bytes", r#"p.slice_bytes(28,2)==hex_bytes("4869")"#),
    ("sniff_cancel", "!sniff_cancel()"),
    ("sniff_status", r#"sniff_status()=="Idle""#),
    ("to_bytes", "p.to_bytes()==wire"),
    ("to_hex", "p.to_hex()==hexadecimal"),
    (
        "undo",
        r#"let q=p.copy(); q.set(0,"ttl",8); q.undo() && raw(q)==wire"#,
    ),
];

// Bounded native operations; upstream support outside these contracts is not implied.
const WORKFLOWS: &[(&str, &str)] = &[
    (
        "sr",
        "let r=sr(cap,#{offline:reply}); raw(r.answered[0][1])==raw(reply) && r.unanswered[0].time==2.125",
    ),
    (
        "sr1",
        "raw(sr1(reply,#{offline:cap}))==wire && sr1(p,#{offline:items})==()",
    ),
    (
        "srp",
        r#"let q=Ether()/IP("192.0.2.1","192.0.2.2")/UDP(1,2); let a=Ether()/IP("192.0.2.2","192.0.2.1")/UDP(2,1); srp(q,#{offline:a}).answered.len()==1"#,
    ),
    (
        "srp1",
        r#"let q=Ether()/ARP("192.0.2.1"); let a=Ether()/ARP(#{op:2,psrc:"192.0.2.1",hwdst:"02:00:00:00:00:01"}); raw(srp1(q,#{offline:a}))==raw(a)"#,
    ),
    (
        "srloop",
        "let r=srloop(p,#{offline:[reply,items]}); r[0].answered.len()==1 && r[1].unanswered.len()==1",
    ),
    (
        "srploop",
        "let r=srploop(Ether()/IP()/UDP(),#{offline:PacketList(),count:2}); r.len()==2 && r[1].unanswered.len()==1",
    ),
    (
        "sendpfast",
        "let r=sendpfast(frame,#{pps:20,count:2}); raw(r[1])==raw(frame) && r[1].time_micros==50000",
    ),
    (
        "bridge_and_sniff",
        "let r=bridge_and_sniff(frame,frame,#{xfrm21:|x| false}); r.captured.len()==2 && r.to_left.is_empty() && raw(r.to_right[0])==raw(frame)",
    ),
    (
        "ARP",
        r#"let b=raw(Ether()/ARP("192.0.2.9")); b.len()==42 && b[13]==6 && b[41]==9"#,
    ),
    (
        "ICMP",
        r#"let b=raw(IP()/ICMP(#{id:42})/Raw("abc")); b.len()==31 && b[9]==1 && b[25]==42"#,
    ),
    (
        "DNS",
        r#"let b=raw(IP()/UDP()/DNS("example.org")); b.len()==57 && b[33]==1 && b[40]==7"#,
    ),
    (
        "add_payload",
        r#"let q=p.copy(); q.add_payload("!"); raw(q)==hex_bytes("4500001f000000004011f6cac0000201c0000202c0002328000b2f42486921") && q.undo() && raw(q)==wire && raw(p)==wire"#,
    ),
    (
        "fragment6",
        "let q=(IPv6()/UDP(9000)/Raw(blob(37,42))).build(); let f=fragment6(q,64,42); f.length==3 && raw(f[0])[6]==44 && raw(f[0])[47]==42 && raw(f[1])[43]==17 && raw(f[2])[43]==32",
    ),
    (
        "PcapReader",
        "let r=PcapReader(input); let a=r.read_packet(); let b=r.read_record(); let eof=r.read_packet()==(); r.close(); raw(a)==wire && b.data==wire && b.seconds==2 && eof",
    ),
    (
        "sniff_collect",
        r#"sniff_start(#{offline:items}); let result=sniff_collect(0); result.length==2 && result[1].time==2.125 && sniff_status()=="Idle""#,
    ),
    (
        "explore",
        r#"explore("ReVeRSe").contains("rarp") && !explore("udp").contains("tcp")"#,
    ),
    (
        "rfc",
        r#"rfc("IP").contains("32..47 | id") && rfc("rarp").contains("dynamic/unknown | sha")"#,
    ),
    (
        "ls",
        r#"ls("udp",true).contains("sport") && ls("udp",false)=="udp""#,
    ),
    (
        "import_hexcap",
        r#"import_hexcap("0x0000:  0102 03\n0x0003:  ff")==hex_bytes("010203ff")"#,
    ),
    (
        "corrupt_bits",
        "let b=blob(2); corrupt_bits(b,16,7)==blob(2,255) && b==blob(2)",
    ),
    (
        "corrupt_bytes",
        "let b=blob(4); let c=corrupt_bytes(b,2,7); let n=0; for i in 0..4 { if c[i]!=0 { n+=1; } } n==2 && b==blob(4)",
    ),
    (
        "IPID_count",
        r#"let q=p.copy(); q.set(0,"id",99); IPID_count(PacketList([q,p,p]))==[[0,0],[99]]"#,
    ),
    (
        "fragment",
        r#"let f=fragment(p,8); f.length==2 && f[0].length==28 && f[1].slice_bytes(20,2)==hex_bytes("4869")"#,
    ),
    (
        "defrag",
        "let f=fragment(p,8); let g=defrag(PacketList([p,f[1],f[0]])); g[0].length==1 && g[1].length==1 && raw(g[1][0])==wire && g[2].length==0",
    ),
    (
        "defragment",
        "let f=fragment(p,8); let l=defragment(PacketList([f[1],f[0]])); l.length==1 && raw(l[0])==wire",
    ),
    (
        "bind_layers",
        r#"let r=bind_layers("ethernet","udp","ethertype",34997); !haslayer(frame,"udp") && haslayer(frame,"udp",r)"#,
    ),
    (
        "split_layers",
        r#"let r=bind_layers("ethernet","udp","ethertype",34997); let before=r; split_layers(r,"ethernet","udp","ethertype",34997); haslayer(frame,"udp",before) && !haslayer(frame,"udp",r)"#,
    ),
    (
        "Ether",
        r#"let q=build(Ether("02:00:00:00:00:09")/IP()/UDP()); q.slice_bytes(0,6)==hex_bytes("020000000009") && q.slice_bytes(12,2)==hex_bytes("0800")"#,
    ),
    (
        "IP",
        r#"let q=build(IP(#{ttl:17,id:4660})/UDP()); q.slice_bytes(4,6)==hex_bytes("123400001111")"#,
    ),
    (
        "IPv6",
        r#"let q=build(IPv6("2001:db8::1","2001:db8::2")/UDP()); q.slice_bytes(8,16)==ipv6_bytes("2001:db8::1") && q.slice_bytes(24,16)==ipv6_bytes("2001:db8::2")"#,
    ),
    (
        "TCP",
        r#"let q=build(IP()/TCP(#{sport:1,dport:443,flags:"PA"})); q.slice_bytes(20,4)==hex_bytes("000101bb") && q.slice_bytes(33,1)==hex_bytes("18")"#,
    ),
    (
        "UDP",
        r#"build(IP()/UDP(49152,9000)).slice_bytes(20,6)==hex_bytes("c00023280008")"#,
    ),
    (
        "Raw",
        r#"build(IP()/UDP()/Raw(blob(3,255))).slice_bytes(28,3)==hex_bytes("ffffff")"#,
    ),
    (
        "build",
        r#"raw(build(IP("192.0.2.1","192.0.2.2")/UDP(49152,9000)/Raw("Hi")))==wire"#,
    ),
    (
        "packet_draft",
        "let d=packet_draft(p); raw(d.build())==wire",
    ),
    (
        "add_layer",
        r#"let d=PacketDraft(); d.add_layer("IP"); d.add_layer("UDP"); d.build().layers()==["IP","UDP"]"#,
    ),
    (
        "insert_layer",
        r#"let d=PacketDraft(); d.add_layer("udp"); d.insert_layer(0,"ipv4"); d.build().layers()==["IP","UDP"]"#,
    ),
    (
        "replace_layer",
        r#"let d=PacketDraft(); d.add_layer("IP"); d.add_layer("TCP"); d.replace_layer(1,"udp"); d.build().layers()==["IP","UDP"]"#,
    ),
    (
        "build_wire",
        r#"let d=packet_draft(p); d.build_wire("automatic")==wire"#,
    ),
    (
        "apply_draft",
        r#"let q=p.copy(); let d=packet_draft(q); d.setfieldval(0,"ttl",12); q.apply_draft(d); q.get(0,"ttl")==12 && q.undo() && raw(q)==wire"#,
    ),
    (
        "add_extension",
        r#"let q=build(IPv6()/UDP()); q.add_extension("hop"); q.length==56 && q.slice_bytes(6,1)==blob(1) && q.slice_bytes(40,1)==blob(1,17)"#,
    ),
    (
        "remove_extension",
        r#"let q=build(IPv6()/UDP()); let b=raw(q); q.add_extension("destination"); q.remove_extension(0); raw(q)==b && q.undo() && q.length==56"#,
    ),
    (
        "insert_bytes",
        r#"let q=p.insert_bytes(29,[0]); q.length==31 && q.slice_bytes(28,3)==hex_bytes("480069") && raw(p)==wire"#,
    ),
    (
        "remove_bytes",
        r#"let q=p.remove_bytes(28,1); q.length==29 && q.slice_bytes(28,1)==hex_bytes("69") && q.original==wire"#,
    ),
    (
        "replace_bytes",
        r#"let q=p.replace_bytes(28,1,[0,255]); q.slice_bytes(28,3)==hex_bytes("00ff69") && raw(p)==wire"#,
    ),
    ("get", r#"p.get(0,"len")==30 && p.get(1,"len")==10"#),
    (
        "set",
        r#"let q=p.copy(); q.set(0,"ttl",7); q.slice_bytes(8,1)==blob(1,7) && q.undo() && raw(q)==wire"#,
    ),
    (
        "normalize",
        "let q=p.copy(); q.replace(10,2,blob(2)); let changed=raw(q)!=wire; q.normalize(); changed && raw(q)==wire",
    ),
    (
        "resolve",
        "let q=p.copy(); q.replace(26,2,blob(2)); let changed=raw(q)!=wire; q.resolve(); changed && raw(q)==wire",
    ),
    (
        "Packet.payload",
        "p.payload.offset==20 && p.payload.fields.dport==9000",
    ),
    (
        "underlayer",
        r#"p.underlayer(2).protocol=="udp" && p.underlayer(0)==()"#,
    ),
    (
        "firstlayer",
        r#"let l=firstlayer(p); l.offset==0 && l.protocol=="ipv4" && l.length==20"#,
    ),
    (
        "lastlayer",
        r#"let l=lastlayer(p); l.offset==28 && l.fields.load==hex_bytes("4869")"#,
    ),
    (
        "getlayer",
        r#"let l=p.getlayer("UDP"); l.index==1 && l.offset==20 && l.fields.sport==49152"#,
    ),
    (
        "getfieldval",
        r#"p.getfieldval("IP","len")==30 && p.getfieldval("UDP",0,"len")==10"#,
    ),
    (
        "setfieldval",
        r#"let q=p.copy(); q.setfieldval("UDP","sport",1234); q.slice_bytes(20,2)==hex_bytes("04d2") && raw(p)==wire"#,
    ),
    (
        "show2",
        r#"let q=p.copy(); q.set(0,"ttl",9); q.undo(); let preview=q.show2(); preview.contains("ttl") && raw(q)==wire && q.redo() && q.get(0,"ttl")==9"#,
    ),
    (
        "sprintf",
        r#"p.sprintf("%IP.src%{UDP::%r,UDP.dport%}")=="192.0.2.1:9000" && p.sprintf("%time% %r,time% %04o,IP.ttl% %u,UDP.dport%")=="00:00:01.125000 1.125000 0100 9000""#,
    ),
    ("println", r#"println("fixture"); true"#),
    ("answers", "answers(reply,p) && !answers(p,p)"),
    (
        "sr_memory",
        "let m=sr_memory(p,PacketList([p,reply])); m.answered==1 && m.unmatched==1 && raw(m.responses()[0])==raw(reply)",
    ),
    (
        "sr1_memory",
        "sr1_memory(p,items)==() && raw(sr1_memory(p,PacketList([p,reply])))==raw(reply)",
    ),
    (
        "rdpcap",
        "let c=rdpcap(input); raw(c[0])==wire && c[1].time_micros==2125000",
    ),
    (
        "CaptureCollection.get",
        "cap.get(-1).time==2.125 && cap.get(-2).time==1.125",
    ),
    (
        "CaptureCollection.replace",
        r#"let c=cap; let q=c.get(1); q.set(0,"ttl",10); c.replace(1,q); raw(c[1])==raw(q) && c[1].time==2.125 && raw(c[0])==wire"#,
    ),
    (
        "PacketList",
        "let l=PacketList([items[1],p]); l.length==2 && l[0].time==2.125 && l[-1].time==1.125",
    ),
    (
        "PacketList.getlayer",
        r#"let l=items.getlayer("UDP"); l.len()==2 && l[1].fields.dport==9000 && items.getlayer("TCP").is_empty()"#,
    ),
    (
        "PacketList.conversations",
        r#"items.conversations().contains("192.0.2.1 → 192.0.2.2  |  UDP 49152 to 9000  |  count 2  |  #0, #1")"#,
    ),
    ("PacketList.plot", r#"items.plot("ttl").contains("64 64")"#),
    (
        "PacketList.multiplot",
        r#"let chart=items.multiplot(["ttl","length"]); chart.contains("64 64") && chart.contains("30 30")"#,
    ),
    (
        "PacketList.diffplot",
        r#"items.diffplot("length").contains("NA 0")"#,
    ),
    (
        "PacketList.afterglow",
        r#"let dot=items.afterglow("dot"); dot.contains("s0 -> e0") && dot.contains("e0 -> d0")"#,
    ),
    (
        "PacketList.sequence",
        r#"let seq=items.sequence(); seq.contains("1 sessions / 0 skipped") && seq.contains("→ #1")"#,
    ),
    (
        "PacketList.nsummary",
        r#"items.nsummary(|q| q.sprintf("%IP.src%"), |q| q.time>2.0)=="0001 192.0.2.1\n""#,
    ),
    (
        "PacketList.show",
        r#"items.show().contains("0001 ") && items.show(#{filter:"TCP"})=="""#,
    ),
    (
        "PacketList.hexdump",
        r#"let dump=PacketList(p).hexdump(2); dump.contains("00000000  45 00 ") && dump.ends_with("... 28 bytes omitted\n")"#,
    ),
];

#[test]
fn each_implemented_entry_has_exactly_one_contract() {
    let registry = api_inventory::registry().unwrap();
    let expected: BTreeSet<_> = registry
        .list()
        .into_iter()
        .filter(|e| e.status == ApiStatus::Implemented)
        .map(|e| e.name.as_str())
        .collect();
    let mut actual = BTreeSet::new();
    for name in SHARED
        .iter()
        .chain(LOCAL)
        .chain(NATIVE)
        .chain(WORKFLOWS)
        .chain(BOUNDED_IO)
        .map(|c| c.0)
        .chain(EXPORTS.iter().map(|c| c.0))
    {
        assert!(actual.insert(name), "duplicate: {name}");
        assert!(
            registry.complete(name).iter().any(|entry| entry == name),
            "{name}"
        );
        assert!(api_inventory::user_help_topic(name).is_ok(), "{name}");
    }
    assert_eq!(expected, actual);
}

const EXPORTS: &[(&str, &str, &[u8])] = &[
    ("Packet.svgdump", "p.svgdump(output)", b"<svg"),
    ("Packet.pngdump", "p.pngdump(output)", b"\x89PNG\r\n\x1a\n"),
    ("Packet.pdfdump", "p.pdfdump(output)", b"%PDF-"),
    ("Packet.psdump", "p.psdump(output)", b"%!PS-Adobe-"),
    (
        "PcapWriter",
        "let w=PcapWriter(output,p.link_type); w.write(p); w.write(cap[1]); w.close()",
        b"\xd4\xc3\xb2\xa1",
    ),
    ("wrpcap", "wrpcap(output,cap)", b"\xd4\xc3\xb2\xa1"),
    ("wrpcapng", "wrpcapng(output,cap)", b"\x0a\x0d\x0d\x0a"),
];

fn fixture() -> (tempfile::TempDir, InteractiveRuntime) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("synthetic.pcapng");
    let mut writer = PcapNgWriter::new(File::create(&path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    let data = rscapy_packet::standard::workbench::parse_hex(HEX).unwrap();
    for time in [1_125_000, 2_125_000] {
        writer.packet(link, time, 30, &data).unwrap();
    }
    writer.finish().unwrap();
    let mut rt = InteractiveRuntime::with_scapy_views();
    let setup = rt.submit(&format!(
        r#"let hexadecimal = "{HEX}"; let wire=hex_bytes(hexadecimal);
        let input={path:?}; let cap=rdpcap(input);
        let p=cap[0]; let items=PacketList(cap);"#
    ));
    assert!(setup.success, "{}", setup.output);
    (dir, rt)
}

#[test]
fn offline_behavior() {
    let (_dir, mut rt) = fixture();
    let setup = rt.submit(
        r#"let reply=ipv4_udp("192.0.2.2","192.0.2.1",9000,49152,blob(0));
        let frame=packet_hex("ethernet","ffffffffffff02000000000188b50001000200080000");"#,
    );
    assert!(setup.success, "{}", setup.output);
    check_cases(&mut rt, WORKFLOWS);
}

#[test]
fn synthetic_exports() {
    let (dir, mut rt) = fixture();
    for &(name, call, header) in EXPORTS {
        let path = dir.path().join(name);
        let script = format!("{{ let output={path:?}; {call}; }}");
        let result = rt.submit(&script);
        assert!(result.success, "{name}: {}", result.output);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(header), "{name}");
        if name.starts_with("wrpcap") || name == "PcapWriter" {
            let check = rt.submit(&format!(
                "{{ let c=rdpcap({path:?}); raw(c[0])==wire && c[1].time==2.125 }}"
            ));
            assert!(
                check.success && check.output.trim() == "true",
                "{name}: {}",
                check.output
            );
        }
        assert!(!rt.submit(&script).success, "overwrite: {name}");
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        assert!(!rt.network_armed());
    }
}

fn run(cases: &[(&str, &str)]) {
    let (_dir, mut rt) = fixture();
    let setup = rt.submit("let s=AsyncSniffer(#{offline:cap}); s.start();");
    assert!(setup.success, "{}", setup.output);
    check_cases(&mut rt, cases);
}

fn check_cases(rt: &mut InteractiveRuntime, cases: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for &(name, check) in cases {
        let result = rt.submit(&format!("{{ {check} }}"));
        let expected = if matches!(name, "print" | "println") {
            "fixture\ntrue"
        } else {
            "true"
        };
        if !result.success || result.output.trim_end() != expected {
            failures.push(format!("{name}: {}", result.output));
        }
        assert!(!rt.network_armed());
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn shared_offline_behavior() {
    run(SHARED);
}
#[test]
fn local_discovery() {
    run(LOCAL);
}
#[test]
fn native_extensions_and_adapters() {
    run(NATIVE);
}

// Exercise the real slot and worker paths without authorizing live I/O.
const BOUNDED_IO: &[(&str, &str)] = &[
    (
        "AsyncSniffer",
        r#"let h=AsyncSniffer(#{offline:items,interval_ms:0}); h.status()=="Idle" && !h.running && h.results==()"#,
    ),
    (
        "AsyncSniffer.start",
        r#"let h=AsyncSniffer(#{offline:p,interval_ms:0}); h.start(); h.results==() && raw(h.join()[0])==wire"#,
    ),
    (
        "AsyncSniffer.join",
        r#"let h=AsyncSniffer(#{offline:cap,interval_ms:0,lfilter:|x| x.time>2.0}); h.start(); h.join().length==1 && h.join(0)[0].time==2.125"#,
    ),
    (
        "AsyncSniffer.stop",
        r#"let h=AsyncSniffer(#{offline:p,interval_ms:2000}); h.start(); h.stop().length==0 && !h.running && h.count==0"#,
    ),
    (
        "sniff",
        "sniff(items,1).length==1 && raw(sniff(p)[0])==wire",
    ),
    (
        "sniff_start",
        r#"sniff_start(cap,0); let batch=sniff_collect(2000); batch[1].time==2.125 && sniff_status()=="Idle""#,
    ),
    (
        "send",
        r#"send(p,#{memory:true}).contains("MEMORY - no network transmission")"#,
    ),
    (
        "sendp",
        r#"sendp(Ether()/IP()/UDP()/Raw(blob(32)),#{memory:true}).contains("Bytes: 74")"#,
    ),
    (
        "send_async",
        r#"send_async(p,#{memory:true}).starts_with("Submitted one packet")"#,
    ),
    (
        "sendp_async",
        r#"sendp_async(Ether()/IP()/UDP()/Raw(blob(32)),#{memory:true}).starts_with("Submitted one packet")"#,
    ),
];

#[test]
fn bounded_io_contracts() {
    let (_dir, mut rt) = fixture();
    for case in BOUNDED_IO {
        check_cases(&mut rt, std::slice::from_ref(case));
        if case.0.ends_with("_async") {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let result = rt.submit("send_status()");
                assert!(result.success);
                if result.output.trim() != "Pending" {
                    assert!(
                        result.output.contains("MEMORY - no network transmission"),
                        "{}",
                        result.output
                    );
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
        }
    }
}
