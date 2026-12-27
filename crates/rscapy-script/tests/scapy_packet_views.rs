//! Synthetic wire bytes and exact strings from Scapy 2.8.0, `NoTheme()`.
//! Each reference packet was re-decoded from bytes before summary/show(dump=True).

use rscapy_packet::{analysis::scapy, payload::Packet, standard::workbench::parse_hex};
use rscapy_script::evaluator::ScriptEngine;

fn decoded(protocol: &str, hex: &str) -> ScriptEngine {
    let mut engine = ScriptEngine::new();
    let _ = engine
        .eval(&format!(r#"let pkt = packet_hex("{protocol}", "{hex}");"#))
        .unwrap();
    engine
}

fn oracle(protocol: &str, hex: &str, summary: &str, dump: &str) {
    let mut engine = decoded(protocol, hex);
    for (call, expected) in [
        (r#"pkt.summary("scapy")"#, summary),
        ("pkt.show(true)", dump),
        (r#"pkt.show("scapy")"#, dump),
    ] {
        assert_eq!(
            engine.eval(call).unwrap().into_string().unwrap(),
            expected,
            "{call}: {hex}"
        );
    }
}

const IP_UDP: &str = "4500001e000000004011f6cbc0000201c0000202c0002328000a50444869";
const IP_UDP_SUMMARY: &str = "IP / UDP 192.0.2.1:49152 > 192.0.2.2:cslistener / Raw";

#[test]
fn decoded_ipv4_udp_empty_flags_and_options() {
    oracle(
        "IP",
        IP_UDP,
        IP_UDP_SUMMARY,
        concat!(
            "###[ IP ]###\n",
            "  version   = 4\n",
            "  ihl       = 5\n",
            "  tos       = 0x0\n",
            "  len       = 30\n",
            "  id        = 0\n",
            "  flags     = \n",
            "  frag      = 0\n",
            "  ttl       = 64\n",
            "  proto     = udp\n",
            "  chksum    = 0xf6cb\n",
            "  src       = 192.0.2.1\n",
            "  dst       = 192.0.2.2\n",
            "  \\options   \\\n",
            "###[ UDP ]###\n",
            "     sport     = 49152\n",
            "     dport     = cslistener\n",
            "     len       = 10\n",
            "     chksum    = 0x5044\n",
            "###[ Raw ]###\n",
            "        load      = b'Hi'\n",
        ),
    );
}

#[test]
fn ethernet_ipv4_tcp_binary_raw() {
    oracle(
        "Ether",
        concat!(
            "02000000000202000000000108004500002e0001000040068e92c0000201c6336402",
            "d43101bb00bc614e0000007b5012ffff16bb0000486921000aff",
        ),
        "Ether / IP / TCP 192.0.2.1:54321 > 198.51.100.2:https SA / Raw",
        concat!(
            "###[ Ethernet ]###\n",
            "  dst       = 02:00:00:00:00:02\n",
            "  src       = 02:00:00:00:00:01\n",
            "  type      = IPv4\n",
            "###[ IP ]###\n",
            "     version   = 4\n",
            "     ihl       = 5\n",
            "     tos       = 0x0\n",
            "     len       = 46\n",
            "     id        = 1\n",
            "     flags     = \n",
            "     frag      = 0\n",
            "     ttl       = 64\n",
            "     proto     = tcp\n",
            "     chksum    = 0x8e92\n",
            "     src       = 192.0.2.1\n",
            "     dst       = 198.51.100.2\n",
            "     \\options   \\\n",
            "###[ TCP ]###\n",
            "        sport     = 54321\n",
            "        dport     = https\n",
            "        seq       = 12345678\n",
            "        ack       = 123\n",
            "        dataofs   = 5\n",
            "        reserved  = 0\n",
            "        flags     = SA\n",
            "        window    = 65535\n",
            "        chksum    = 0x16bb\n",
            "        urgptr    = 0\n",
            "        options   = []\n",
            "###[ Raw ]###\n",
            "           load      = b'Hi!\\x00\\n\\xff'\n",
        ),
    );
}

#[test]
fn ethernet_ipv6_udp_short_domain_payload_is_raw() {
    oracle(
        "ethernet",
        concat!(
            "02000000000202000000000186dd67f12345000e111c20010db8000000010000000000000001",
            "20010db8000000000000000000000002003504d2000e2aed486921000aff",
        ),
        "Ether / IPv6 / UDP 2001:db8:0:1::1:domain > 2001:db8::2:search_agent / Raw",
        r###"###[ Ethernet ]###
  dst       = 02:00:00:00:00:02
  src       = 02:00:00:00:00:01
  type      = IPv6
###[ IPv6 ]###
     version   = 6
     tc        = 127
     fl        = 74565
     plen      = 14
     nh        = UDP
     hlim      = 28
     src       = 2001:db8:0:1::1
     dst       = 2001:db8::2
###[ UDP ]###
        sport     = domain
        dport     = search_agent
        len       = 14
        chksum    = 0x2aed
###[ Raw ]###
           load      = b'Hi!\x00\n\xff'
"###,
    );
}

#[test]
fn ipv6_tcp_no_raw_and_nine_bit_flags() {
    oracle(
        "IPv6",
        concat!(
            "67f123450014061c20010db800000001000000000000000120010db8000000000000000000000002",
            "30390050ffffffff00abcdef5bffffff49370015",
        ),
        "IPv6 / TCP 2001:db8:0:1::1:italk > 2001:db8::2:www_http FSRPAUECN",
        r"###[ IPv6 ]###
  version   = 6
  tc        = 127
  fl        = 74565
  plen      = 20
  nh        = TCP
  hlim      = 28
  src       = 2001:db8:0:1::1
  dst       = 2001:db8::2
###[ TCP ]###
     sport     = italk
     dport     = www_http
     seq       = 4294967295
     ack       = 11259375
     dataofs   = 5
     reserved  = 5
     flags     = FSRPAUECN
     window    = 65535
     chksum    = 0x4937
     urgptr    = 21
     options   = []
",
    );
}

#[test]
fn ipv4_dscp_ecn_tcp_options_and_raw_quote_selection() {
    oracle(
        "ipv4",
        concat!(
            "45ab004c456740002b061d63c0000201c6336402d4311f900000000000000000a0022000e5960000",
            "020405b40402080a0000007b000001c801030307000108090a0b0c0d1b20275c7e7f80ff",
        ),
        "IP / TCP 192.0.2.1:54321 > 198.51.100.2:http_alt S / Raw",
        r#"###[ IP ]###
  version   = 4
  ihl       = 5
  tos       = 0xab
  len       = 76
  id        = 17767
  flags     = DF
  frag      = 0
  ttl       = 43
  proto     = tcp
  chksum    = 0x1d63
  src       = 192.0.2.1
  dst       = 198.51.100.2
  \options   \
###[ TCP ]###
     sport     = 54321
     dport     = http_alt
     seq       = 0
     ack       = 0
     dataofs   = 10
     reserved  = 0
     flags     = S
     window    = 8192
     chksum    = 0xe596
     urgptr    = 0
     options   = [('MSS', 1460), ('SAckOK', b''), ('Timestamp', (123, 456)), ('NOP', None), ('WScale', 7)]
###[ Raw ]###
        load      = b"\x00\x01\x08\t\n\x0b\x0c\r\x1b '\\~\x7f\x80\xff"
"#,
    );
}

#[test]
fn standalone_transport_headers_and_escaped_quotes() {
    oracle(
        "udp",
        "c350ea600012000061626322275c090a0dff",
        "UDP 50000 > 60000 / Raw",
        r#"###[ UDP ]###
  sport     = 50000
  dport     = 60000
  len       = 18
  chksum    = 0x0
###[ Raw ]###
     load      = b'abc"\'\\\t\n\r\xff'
"#,
    );
    oracle(
        "tcp",
        "0014005000000000000000005000200000000000",
        "TCP ftp_data > www_http ",
        concat!(
            "###[ TCP ]###\n",
            "  sport     = ftp_data\n",
            "  dport     = www_http\n",
            "  seq       = 0\n",
            "  ack       = 0\n",
            "  dataofs   = 5\n",
            "  reserved  = 0\n",
            "  flags     = \n",
            "  window    = 8192\n",
            "  chksum    = 0x0\n",
            "  urgptr    = 0\n",
            "  options   = []\n",
        ),
    );
}

#[test]
fn summaries_without_transport_use_the_innermost_addresses() {
    oracle(
        "Ether",
        "02000000000202000000000188b5486921000aff",
        "02:00:00:00:00:01 > 02:00:00:00:00:02 (0x88b5) / Raw",
        r"###[ Ethernet ]###
  dst       = 02:00:00:00:00:02
  src       = 02:00:00:00:00:01
  type      = 0x88b5
###[ Raw ]###
     load      = b'Hi!\x00\n\xff'
",
    );
    oracle(
        "ipv4",
        "4500001c0001200c4011d6c0c0000201c00002026162636465666768",
        "192.0.2.1 > 192.0.2.2 udp frag:12 / Raw",
        r"###[ IP ]###
  version   = 4
  ihl       = 5
  tos       = 0x0
  len       = 28
  id        = 1
  flags     = MF
  frag      = 12
  ttl       = 64
  proto     = udp
  chksum    = 0xd6c0
  src       = 192.0.2.1
  dst       = 192.0.2.2
  \options   \
###[ Raw ]###
     load      = b'abcdefgh'
",
    );
    oracle(
        "ipv6",
        "6000000000003b4020010db800000000000000000000000120010db8000000000000000000000002",
        "2001:db8::1 > 2001:db8::2 (59)",
        r"###[ IPv6 ]###
  version   = 6
  tc        = 0
  fl        = 0
  plen      = 0
  nh        = No Next Header
  hlim      = 64
  src       = 2001:db8::1
  dst       = 2001:db8::2
",
    );
}

#[test]
fn native_defaults_and_edit_history_survive_both_views() {
    let mut engine = decoded("IP", IP_UDP);
    let value = engine.eval(r#"
        let native = pkt.summary();
        let details = pkt.show();
        let before = raw(pkt);
        let timestamp = pkt.time_micros;
        pkt.set(1, "sport", 54321);
        let after = raw(pkt);
        let changed = pkt.summary("scapy").contains("192.0.2.1:54321") && pkt.show(true).contains("sport     = 54321");
        let undone = pkt.undo();
        let same = raw(pkt) == before && pkt.show("scapy").contains("sport     = 49152")
            && pkt.summary("scapy") == "IP / UDP 192.0.2.1:49152 > 192.0.2.2:cslistener / Raw"
            && pkt.show() == details && pkt.summary() == native && pkt.to_string() == native;
        changed && undone && same && native.starts_with("30 bytes | ") && details.contains("Packet: 30 bytes")
            && pkt.redo() && raw(pkt) == after && pkt.original == before && timestamp == pkt.time_micros
    "#).unwrap();
    assert!(value.as_bool().unwrap());
}

#[test]
fn rejects_unknown_modes_and_non_dump_show() {
    let mut engine = decoded("IP", IP_UDP);
    for call in [
        "pkt.show(false)",
        r#"pkt.show("other")"#,
        r#"pkt.summary("other")"#,
    ] {
        assert!(engine.eval(call).is_err(), "{call}");
    }
    assert_eq!(
        engine
            .eval(r#"pkt.summary("scapy")"#)
            .unwrap()
            .into_string()
            .unwrap(),
        IP_UDP_SUMMARY
    );
}

#[test]
fn echo_header_is_not_a_raw_payload() {
    oracle(
        "icmp",
        "0800000000010001",
        "ICMP echo-request 0",
        r"###[ ICMP ]###
  type      = echo-request
  code      = 0
  chksum    = 0x0
  id        = 0x1
  seq       = 0x1
  unused    = b''
",
    );
    let mut engine = decoded("icmp", "0800000000010001");
    assert!(
        engine
            .eval(r#"pkt.layers("scapy") == ["ICMP"] && pkt.layers(true) == ["icmp", "raw"]"#)
            .unwrap()
            .as_bool()
            .unwrap()
    );
}

#[test]
fn repeated_dot1q_ipv4_echo_reply_with_data() {
    oracle(
        "Ether",
        concat!(
            "0200000000010200000000028100b02a81004ffe0800",
            "45000020000140004001b6d8c0000202c00002010000f8951234abcd486900ff"
        ),
        "Ether / Dot1Q / Dot1Q / IP / ICMP 192.0.2.2 > 192.0.2.1 echo-reply 0 / Raw",
        r"###[ Ethernet ]###
  dst       = 02:00:00:00:00:01
  src       = 02:00:00:00:00:02
  type      = n_802_1Q
###[ 802.1Q ]###
     prio      = 5
     dei       = 1
     vlan      = 42
     type      = n_802_1Q
###[ 802.1Q ]###
        prio      = 2
        dei       = 0
        vlan      = 4094
        type      = IPv4
###[ IP ]###
           version   = 4
           ihl       = 5
           tos       = 0x0
           len       = 32
           id        = 1
           flags     = DF
           frag      = 0
           ttl       = 64
           proto     = icmp
           chksum    = 0xb6d8
           src       = 192.0.2.2
           dst       = 192.0.2.1
           \options   \
###[ ICMP ]###
              type      = echo-reply
              code      = 0
              chksum    = 0xf895
              id        = 0x1234
              seq       = 0xabcd
              unused    = b''
###[ Raw ]###
                 load      = b'Hi\x00\xff'
",
    );
}

#[test]
fn arp_request_and_tagged_reply_with_padding() {
    oracle(
        "Ether",
        "ffffffffffff02000000000108060001080006040001020000000001c0000201000000000000c0000202",
        "Ether / ARP who has 192.0.2.2 says 192.0.2.1",
        r"###[ Ethernet ]###
  dst       = ff:ff:ff:ff:ff:ff
  src       = 02:00:00:00:00:01
  type      = ARP
###[ ARP ]###
     hwtype    = Ethernet (10Mb)
     ptype     = IPv4
     hwlen     = 6
     plen      = 4
     op        = who-has
     hwsrc     = 02:00:00:00:00:01
     psrc      = 192.0.2.1
     hwdst     = 00:00:00:00:00:00
     pdst      = 192.0.2.2
",
    );
    oracle(
        "Ether",
        "0200000000010200000000028100b02a08060001080006040002020000000002c0000202020000000001c00002010000",
        "Ether / Dot1Q / ARP is at 02:00:00:00:00:02 says 192.0.2.2 / Padding",
        r"###[ Ethernet ]###
  dst       = 02:00:00:00:00:01
  src       = 02:00:00:00:00:02
  type      = n_802_1Q
###[ 802.1Q ]###
     prio      = 5
     dei       = 1
     vlan      = 42
     type      = ARP
###[ ARP ]###
        hwtype    = Ethernet (10Mb)
        ptype     = IPv4
        hwlen     = 6
        plen      = 4
        op        = is-at
        hwsrc     = 02:00:00:00:00:02
        psrc      = 192.0.2.2
        hwdst     = 02:00:00:00:00:01
        pdst      = 192.0.2.1
###[ Padding ]###
           load      = b'\x00\x00'
",
    );
}

#[test]
fn tag_type_and_terminal_dot1q_summary() {
    oracle(
        "Ether",
        "0200000000020200000000018100000a88b54869",
        "Ether / 802.1q 02:00:00:00:00:01 > 02:00:00:00:00:02 (0x88b5) vlan 10 / Raw",
        r"###[ Ethernet ]###
  dst       = 02:00:00:00:00:02
  src       = 02:00:00:00:00:01
  type      = n_802_1Q
###[ 802.1Q ]###
     prio      = 0
     dei       = 0
     vlan      = 10
     type      = 0x88b5
###[ Raw ]###
        load      = b'Hi'
",
    );
    oracle(
        "Ether",
        "02000000000102000000000288a8006486dd6000000000003b4020010db800000000000000000000000120010db8000000000000000000000002",
        "Ether / Dot1AD / 2001:db8::1 > 2001:db8::2 (59)",
        r"###[ Ethernet ]###
  dst       = 02:00:00:00:00:01
  src       = 02:00:00:00:00:02
  type      = 802_1AD
###[ 802_1AD ]###
     prio      = 0
     dei       = 0
     vlan      = 100
     type      = IPv6
###[ IPv6 ]###
        version   = 6
        tc        = 0
        fl        = 0
        plen      = 0
        nh        = No Next Header
        hlim      = 64
        src       = 2001:db8::1
        dst       = 2001:db8::2
",
    );
}

#[test]
fn wifi_class_names_are_unambiguous() {
    for (id, length, class) in [
        ("dot11qos", 2, "Dot11QoS"),
        ("dot11beacon", 12, "Dot11Beacon"),
        ("dot11proberesp", 12, "Dot11ProbeResp"),
    ] {
        let packet = Packet::from_bytes(id, &vec![0; length]).unwrap();
        assert_eq!(scapy::layer_names(&packet).unwrap(), [class]);
    }
}

#[test]
fn unsupported_or_incomplete_packets_must_not_look_like_valid_raw_data() {
    for (protocol, hex, reason) in [
        ("icmp", "08000000", "Truncated"),
        ("icmp", "00000000000100", "Truncated"),
        ("icmp", "0801000000010001", "ICMPv4"),
        ("icmp", "0300000000010001", "ICMPv4"),
        (
            "arp",
            "0001080006040003020000000001c0000201000000000000c0000202",
            "ARP",
        ),
        (
            "arp",
            "0001080005040001020000000001c0000201000000000000c0000202",
            "ARP",
        ),
        (
            "arp",
            "000186dd06040001020000000001c0000201000000000000c0000202",
            "ARP",
        ),
        ("udp", "c000003500140000000001000000000000000000", "layer"),
        (
            "udp",
            "c00014e900140000000001000000000000000000",
            "application",
        ),
        ("udp", "c000007b001000000707070707070707", "application"),
        ("udp", "c000ea6000070000", "length"),
        ("udp", "c000ea6000080000ff", "length"),
        ("udp", "c000ea6000090000", "length"),
        ("udp", "c00001bc00080000", "service"),
        (
            "ipv4",
            "4500001e000000004011f6cbc0000201c0000202c0002328000a5044",
            "truncated",
        ),
        (
            "ipv4",
            "4500001e000000004011f6cbc0000201c0000202c0002328000a504448690000",
            "padding",
        ),
        (
            "ipv4",
            "4500001e000020004011f6cbc0000201c0000202c0002328000a50444869",
            "fragment",
        ),
        (
            "ipv4",
            "460000200001000040118c95c0000201c633640201000000c00023280008307e",
            "options",
        ),
        (
            "tcp",
            "001400500000000000000000600220000000000002030500",
            "option",
        ),
        (
            "tcp",
            "0014005000000000000000006002200000000000fe040500",
            "option",
        ),
    ] {
        let mut engine = decoded(protocol, hex);
        for call in [
            r#"pkt.summary("scapy")"#,
            "pkt.show(true)",
            r#"pkt.show("scapy")"#,
        ] {
            let error = engine.eval(call).unwrap_err();
            assert!(error.contains(reason), "{call}: {hex}: {error}");
        }
        assert!(
            engine
                .eval("!pkt.modified && raw(pkt) == pkt.original")
                .unwrap()
                .as_bool()
                .unwrap()
        );
    }
}

#[test]
fn sdk_payload_only_packet_uses_a_virtual_raw_layer() {
    let packet = Packet {
        layers: Vec::new(),
        payload: vec![0x48, 0x69, 0x21, 0, 10, 255],
    };
    assert_eq!(scapy::summary(&packet, 6).unwrap(), "Raw");
    assert_eq!(
        scapy::show(&packet, 6).unwrap(),
        "###[ Raw ]###\n  load      = b'Hi!\\x00\\n\\xff'\n"
    );
    assert!(scapy::show(&packet, 7).is_err());
}

#[test]
fn sdk_rejects_an_out_of_range_tcp_offset_before_scaling_it() {
    let data = parse_hex("0014005000000000000000005000200000000000").unwrap();
    let mut packet = Packet::from_bytes("tcp", &data).unwrap();
    packet.layers[0].fields.insert(
        "data_offset".into(),
        rscapy_fields::value::FieldValue::Unsigned(0x4000_0005),
    );
    assert!(scapy::show(&packet, data.len()).is_err());
    assert!(scapy::summary(&packet, data.len()).is_err());
}

#[test]
fn sdk_requires_the_actual_decoded_fields() {
    let data = parse_hex(IP_UDP).unwrap();
    let mut packet = Packet::from_bytes("IP", &data).unwrap();
    packet.layers[0].fields.remove("ecn");
    assert!(
        scapy::show(&packet, data.len())
            .unwrap_err()
            .contains("ecn")
    );
    packet.layers[1].fields.remove("sport");
    assert!(
        scapy::summary(&packet, data.len())
            .unwrap_err()
            .contains("sport")
    );
}

#[test]
fn transport_specific_services_and_sack_padding() {
    oracle(
        "udp",
        "0202ea6000080000",
        "UDP syslog > 60000",
        r"###[ UDP ]###
  sport     = syslog
  dport     = 60000
  len       = 8
  chksum    = 0x0
",
    );
    let mut tcp = decoded("TCP", "0202ea6000000000000000005002200000000000");
    assert_eq!(
        tcp.eval(r#"pkt.summary("scapy")"#)
            .unwrap()
            .into_string()
            .unwrap(),
        "TCP shell > 60000 S"
    );
    oracle(
        "tcp",
        "c000c00100000000000000008002200000000000050a0000007b000001c80000",
        "TCP 49152 > 49153 S",
        r"###[ TCP ]###
  sport     = 49152
  dport     = 49153
  seq       = 0
  ack       = 0
  dataofs   = 8
  reserved  = 0
  flags     = S
  window    = 8192
  chksum    = 0x0
  urgptr    = 0
  options   = [('SAck', (123, 456)), ('EOL', None)]
",
    );
}

#[test]
fn dump_accepts_exact_limit_and_rejects_one_more_byte() {
    for payload_len in [65_409, 65_410] {
        let mut data = vec![0xc0, 0, 0xc0, 1];
        data.extend_from_slice(&(payload_len + 8u16).to_be_bytes());
        data.extend_from_slice(&[0, 0]);
        data.resize(usize::from(payload_len) + 8, b'A');
        let mut engine = ScriptEngine::new();
        engine.set_bytes("data", data);
        let dump = engine.eval(r#"let pkt = packet("udp", data); pkt.show(true)"#);
        if payload_len == 65_409 {
            let dump = dump.unwrap().into_string().unwrap();
            assert_eq!(dump.len(), 65_536);
            assert!(dump.ends_with("A'\n"));
        } else {
            assert!(dump.unwrap_err().contains("display limit"));
        }
    }
}

#[test]
fn dump_limit_counts_escaped_bytes_and_never_truncates() {
    let mut engine = ScriptEngine::new();
    let _ = engine
        .eval(r#"let pkt = ipv4_udp("192.0.2.1", "192.0.2.2", 49152, 9000, blob(16384, 0));"#)
        .unwrap();
    for call in ["pkt.show(true)", r#"pkt.show("scapy")"#] {
        assert!(engine.eval(call).unwrap_err().contains("display limit"));
    }
    assert_eq!(
        engine
            .eval(r#"pkt.summary("scapy")"#)
            .unwrap()
            .into_string()
            .unwrap(),
        IP_UDP_SUMMARY
    );
}
