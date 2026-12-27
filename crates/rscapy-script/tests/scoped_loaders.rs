use rhai::{Dynamic, Engine};
use rscapy_script::packet_api;

fn engine() -> Engine {
    let mut e = Engine::new();
    packet_api::register(&mut e);
    e
}

#[test]
fn scoped_round_trips() {
    let e = engine();
    for script in [
        r#"let h=load_layer("localudp", "rscapy-profile\t1\nalias\tlocaludp\tudp");
        let b=blob(8); b[5]=8; packet_draft(b,h).build_wire("manual",h)==b"#,
        r#"let h=load_contrib("demo", [["kind",4],["code",12]]);
        let b=packet_draft(#{kind:10,code:291},h).build_wire("manual",h);
        b[0]==161 && b[1]==35 && packet_draft(b,h).build_wire("manual",h)==b"#,
        r#"let h=load_contrib("demo", [["kind",16]], "rscapy-profile\t1\nalias\tlocaldemo\tdemo");
        let p=packet_hex("ethernet","ffffffffffff02000000000188b50001");
        let old=h; h.bind_layers("ethernet","localdemo","ethertype",34997);
        layers(p,h)==["ethernet","demo"] && !haslayer(p,"demo",old) && !haslayer(p,"demo")"#,
    ] {
        assert!(e.eval::<bool>(script).unwrap(), "{script}");
    }
    for name in ["demo", "localudp", "localdemo"] {
        assert!(
            e.eval::<Dynamic>(&format!("load_layer(\"{name}\")"))
                .is_err()
        );
    }
}

#[test]
fn invalid_declarations_and_input() {
    let e = engine();
    for script in [
        r#"load_contrib("udp",[["a",8]])"#,
        r#"load_contrib("demo",[])"#,
        r#"load_contrib("demo",[["a",7]])"#,
        r#"load_contrib("demo",[["a",40]])"#,
        r#"load_contrib("demo",[["a",8],["a",8]])"#,
        r#"load_contrib("demo",[["a",8,0]])"#,
        r#"load_contrib("demo",[["a",8]],"bad")"#,
        r#"packet_draft(blob(1),load_contrib("demo",[["a",16]]))"#,
        r#"let h=load_contrib("demo",[["a",8]]); packet_draft(#{a:256},h).build_wire("manual",h)"#,
    ] {
        assert!(e.eval::<Dynamic>(script).is_err(), "{script}");
    }
}
