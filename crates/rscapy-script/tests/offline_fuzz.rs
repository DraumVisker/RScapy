use rhai::Engine;
use rscapy_script::{composition_api, native_packet};

fn engine() -> Engine {
    let mut engine = Engine::new();
    engine.set_max_operations(100_000);
    native_packet::register(&mut engine);
    composition_api::register(&mut engine);
    engine
}

#[test]
fn seeded_samples_are_fresh_and_repeatable() {
    assert!(
        engine()
            .eval::<bool>(
                r#"
        let s = IP() / UDP(9000) / Raw("abc");
        let before = s.hexstr();
        let a = fuzz(s, 42).to_hex();
        a == fuzz(s, 42).to_hex() && a != fuzz(s, 43).to_hex()
            && a.ends_with("616263") && s.hexstr() == before && fuzz(s).length == 31
    "#
            )
            .unwrap()
    );
}

#[test]
fn explicit_defaults_are_pinned() {
    assert!(
        engine()
            .eval::<bool>(
                r#"
        let u = IP(#{ttl:64,id:0}) / UDP(#{sport:49152}) / DNS(#{id:4660});
        let t = IPv6(#{hlim:64}) / TCP(#{sport:49152,seq:0,window:1234,flags:"S"});
        let i = ICMP(#{id:0,seq:0});
        fuzz(u, 7).to_hex() == u.hexstr() && fuzz(t, 7).to_hex() == t.hexstr()
            && fuzz(i, 7).to_hex() == i.hexstr()
    "#
            )
            .unwrap()
    );
}

#[test]
fn omitted_fields_vary_and_incomplete_stacks_fail() {
    let engine = engine();
    for stack in ["DNS()", "ICMP()", "IPv6() / TCP(1234, 80)", "IP() / UDP()"] {
        assert!(
            engine
                .eval::<bool>(&format!(
                    "let s = {stack}; fuzz(s, 0).to_hex() != s.hexstr()"
                ))
                .unwrap()
        );
    }
    assert!(engine.eval::<rhai::Dynamic>("fuzz(IP(), 1)").is_err());
}
