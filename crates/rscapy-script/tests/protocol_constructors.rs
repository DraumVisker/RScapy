use rhai::{Blob, Dynamic, Engine};
use rscapy_core::checksum::internet_checksum;
use rscapy_packet::standard::dns;
use rscapy_script::{composition_api, native_packet};

fn engine() -> Engine {
    let mut engine = Engine::new();
    engine.set_max_operations(100_000);
    native_packet::register(&mut engine);
    composition_api::register(&mut engine);
    engine
}

#[test]
fn rhai_assertions() {
    let engine = engine();
    for script in [
        r#"let b = raw(Ether()/ARP("192.0.2.9")); b.len() == 42 && b[13] == 6 && b[41] == 9"#,
        r#"let b = raw(IP()/ICMP(#{id: 42})/Raw("abc")); b.len() == 31 && b[9] == 1 && b[25] == 42"#,
        r#"let b = raw(IP()/UDP()/DNS("example.org")); b.len() == 57 && b[33] == 1 && b[40] == 7"#,
        "ARP().build().length == 28 && ICMP().build().length == 8 && DNS().build().length == 17",
        "(Ether()/(IP()/(ICMP(0)/Raw(blob(1))))).build().length == 43",
        "(IP()/ICMP()/Raw(blob(65507))).build().length == 65535",
    ] {
        assert!(engine.eval::<bool>(script).unwrap(), "{script}");
    }
}

#[test]
fn arp_reply_addresses() {
    let bytes = engine().eval::<Blob>(r#"raw(Ether()/ARP(#{op:2, hwsrc:"02:01:02:03:04:05", psrc:"192.0.2.1", hwdst:"02:06:07:08:09:0a", pdst:"192.0.2.2"}))"#).unwrap();
    assert_eq!(
        &bytes[12..],
        &[
            8, 6, 0, 1, 8, 0, 6, 4, 0, 2, 2, 1, 2, 3, 4, 5, 192, 0, 2, 1, 2, 6, 7, 8, 9, 10, 192,
            0, 2, 2
        ]
    );
}

#[test]
fn echo_checksum_includes_odd_payload() {
    let bytes = engine()
        .eval::<Blob>(r#"raw(IP(#{ttl:17})/ICMP(#{type:0, code:0, id:65535, seq:258})/Raw("abc"))"#)
        .unwrap();
    assert_eq!(&bytes[8..10], &[17, 1]);
    assert_eq!(&bytes[20..22], &[0, 0]);
    assert_eq!(&bytes[24..], b"\xff\xff\x01\x02abc");
    assert_eq!(internet_checksum(&bytes[..20]), 0);
    assert_eq!(internet_checksum(&bytes[20..]), 0);
}

#[test]
fn dns_question_and_udp_checksum() {
    let bytes = engine()
        .eval::<Blob>(
            r#"raw(IP()/UDP()/DNS(#{id:65535, rd:false, qname:"example.org.", qtype:28}))"#,
        )
        .unwrap();
    let query = dns::parse(&bytes[28..]).unwrap();
    assert_eq!(
        (query.id, query.flags, query.questions.len()),
        (65535, 0, 1)
    );
    assert_eq!(query.questions[0].name, "example.org.");
    assert_eq!(query.questions[0].qtype, 28);
    assert_eq!(&bytes[22..26], &[0, 53, 0, 37]);
    let pseudo = [&bytes[12..20], &[0, 17], &bytes[24..26], &bytes[20..]].concat();
    assert_eq!(internet_checksum(&pseudo), 0);
}

#[test]
fn reject_invalid_fields_and_stacks() {
    let engine = engine();
    for script in [
        "ARP(#{extra:1})",
        "ICMP(#{extra:1})",
        "DNS(#{extra:1})",
        "ARP(#{op:3})",
        "ARP(#{op:-1})",
        "ARP(#{hwsrc:\"ff\"})",
        "ARP(\"::1\")",
        "ICMP(256)",
        "ICMP(3)",
        "ICMP(#{code:1})",
        "ICMP(#{seq:-1})",
        "ICMP(#{id:65536})",
        "DNS(#{rd:1})",
        "DNS(#{qtype:0})",
        "DNS(#{qtype:65536})",
        "DNS(#{id:-1})",
        "DNS(\"\")",
        "DNS(\"a..b\")",
        "DNS(#{qname:1})",
        "ARP()/Raw()",
        "IP()/ARP()",
        "IPv6()/ICMP()",
        "Ether()/ICMP()",
        "TCP()/DNS()",
        "IP()/DNS()",
        "UDP()/DNS()/Raw()",
        "IP()/ICMP()/Raw(blob(65508))",
    ] {
        assert!(engine.eval::<Dynamic>(script).is_err(), "{script}");
    }
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert!(
        engine
            .eval::<bool>(&format!("raw(DNS(\"{name}.\")).len() == 271"))
            .unwrap()
    );
    for invalid in [format!("{name}b"), format!("{label}a")] {
        assert!(
            engine
                .eval::<Dynamic>(&format!("DNS(\"{invalid}\")"))
                .is_err()
        );
    }
}
