use rhai::{Blob, Dynamic, Engine};
use rscapy_script::{composition_api, native_packet};

fn engine() -> Engine {
    let mut engine = Engine::new();
    native_packet::register(&mut engine);
    composition_api::register(&mut engine);
    engine
}

#[test]
fn defaults_and_destinations() {
    let e = engine();
    let frame = e.eval::<Blob>("raw(Ether()/IP()/UDP()/Raw())").unwrap();
    assert_eq!(&frame[12..18], &[8, 0, 69, 0, 0, 28]);
    assert_eq!(&frame[34..40], &[192, 0, 0, 53, 0, 8]);
    let v6 = e
        .eval::<Blob>(r#"raw(Ether("02:00:00:00:00:09")/IPv6("2001:db8::1")/TCP(443))"#)
        .unwrap();
    assert_eq!(v6[5], 9);
    assert_eq!(&v6[54..58], &[192, 0, 1, 187]);
    assert_eq!(v6[67], 2);
}

#[test]
fn fields_survive_grouping_and_checksum_assembly() {
    let e = engine();
    let stack = r#"let s = Ether(#{src:"02:00:00:00:00:07"}) / (IP(#{ttl:17,id:4660}) / (TCP(#{sport:1,dport:2,seq:4294967295,ack:9,flags:"PA",window:512}) / Raw(#{load:"abc"})));"#;
    let bytes = e.eval::<Blob>(&format!("{stack} raw(s)")).unwrap();
    assert_eq!(bytes[11], 7);
    assert_eq!(&bytes[18..24], &[18, 52, 0, 0, 17, 6]);
    assert_eq!(
        &bytes[34..50],
        &[0, 1, 0, 2, 255, 255, 255, 255, 0, 0, 0, 9, 80, 24, 2, 0]
    );
    assert_eq!(&bytes[54..], b"abc");
    for expr in [
        stack,
        "let s = IPv6(#{hlim:5})/UDP(#{sport:7,dport:8})/Raw(#{load:blob(3,255)});",
        "let s = IPv6()/TCP();",
        "let s = IP()/UDP(9000);",
    ] {
        let shown = e.eval::<String>(&format!("{expr} show2(s)")).unwrap();
        assert!(shown.contains("TRANSPORT_CHECKSUM_VALID"), "{shown}");
        assert_eq!(
            shown,
            e.eval::<String>(&format!("{expr} build(s).show()"))
                .unwrap()
        );
    }
}

#[test]
fn rejects_invalid_options_and_incomplete_stacks() {
    let e = engine();
    for expr in [
        "IP(#{ttl:256})",
        "IP(#{id:-1})",
        "IPv6(#{hlim:256})",
        "TCP(#{seq:4294967296})",
        "TCP(#{flags:\"X\"})",
        "UDP(#{sport:-1})",
        "UDP(#{dport:true})",
        "Ether(#{foo:1})",
        "Raw(#{load:42})",
        "build(IP())",
        "show2(TCP())",
        "build(IP()/TCP()/Raw(blob(65496)))",
    ] {
        assert!(e.eval::<Dynamic>(expr).is_err(), "{expr}");
    }
}
