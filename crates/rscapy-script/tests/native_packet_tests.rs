use rhai::{Dynamic, Engine, INT, Scope};

use rscapy_script::native_packet::{NativePacket, register};

fn engine() -> Engine {
    let mut engine = Engine::new();

    engine.set_max_operations(100_000);

    register(&mut engine);

    engine
}

const BUILD: &str = "let pkt = ipv4_udp(
        \"192.0.2.1\",
        \"192.0.2.2\",
        49152,
        9000,
        blob(4, 1)
    );";

fn script(code: &str) -> String {
    format!("{BUILD} {code}")
}

#[test]
fn construct_native_packet() {
    let packet = engine().eval::<NativePacket>(&script("pkt")).unwrap();

    assert_eq!(packet.bytes().len(), 32);
    assert_eq!(packet.protocol(), "ipv4");
}

#[test]
fn packet_length_property() {
    assert_eq!(engine().eval::<INT>(&script("pkt.length")).unwrap(), 32,);
}

#[test]
fn packet_protocol_property() {
    assert_eq!(
        engine().eval::<String>(&script("pkt.protocol")).unwrap(),
        "ipv4",
    );
}

#[test]
fn initial_modified_property() {
    assert!(!engine().eval::<bool>(&script("pkt.modified")).unwrap());
}

#[test]
fn get_integer_field() {
    assert_eq!(
        engine()
            .eval::<INT>(&script("pkt.get(0, \"ttl\")"))
            .unwrap(),
        64,
    );
}

#[test]
fn set_integer_field() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "pkt.set(0, \"ttl\", 32);
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        32,
    );
}

#[test]
fn modified_property_after_edit() {
    assert!(
        engine()
            .eval::<bool>(&script(
                "pkt.set(0, \"ttl\", 32);
                 pkt.modified"
            ))
            .unwrap()
    );
}

#[test]
fn reject_negative_value() {
    assert!(
        engine()
            .eval::<Dynamic>(&script("pkt.set(0, \"ttl\", -1)"))
            .is_err()
    );
}

#[test]
fn reject_overflowing_field() {
    assert!(
        engine()
            .eval::<Dynamic>(&script("pkt.set(0, \"ttl\", 999)"))
            .is_err()
    );
}

#[test]
fn reject_invalid_layer() {
    assert!(
        engine()
            .eval::<Dynamic>(&script("pkt.get(999, \"ttl\")"))
            .is_err()
    );
}

#[test]
fn reject_missing_field() {
    assert!(
        engine()
            .eval::<Dynamic>(&script("pkt.get(0, \"missing\")"))
            .is_err()
    );
}

#[test]
fn clone_is_independent() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "let other = pkt.clone();
                 other.set(0, \"ttl\", 10);
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        64,
    );
}

#[test]
fn undo_native_packet() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "pkt.set(0, \"ttl\", 32);
                 pkt.undo();
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        64,
    );
}

#[test]
fn redo_native_packet() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "pkt.set(0, \"ttl\", 32);
                 pkt.undo();
                 pkt.redo();
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        32,
    );
}

#[test]
fn reset_native_packet() {
    assert!(
        !engine()
            .eval::<bool>(&script(
                "pkt.set(0, \"ttl\", 32);
                 pkt.reset();
                 pkt.modified"
            ))
            .unwrap()
    );
}

#[test]
fn packet_summary() {
    let result = engine().eval::<String>(&script("pkt.summary()")).unwrap();

    assert!(result.contains("32"));
}

#[test]
fn packet_show() {
    let result = engine().eval::<String>(&script("pkt.show()")).unwrap();

    assert!(result.contains("ttl"));
    assert!(result.contains("TRANSPORT_CHECKSUM_VALID"));
}

#[test]
fn packet_hexdump() {
    let result = engine().eval::<String>(&script("pkt.hexdump()")).unwrap();

    assert!(result.contains("45"));
}

#[test]
fn packet_hex_roundtrip() {
    let result = engine()
        .eval::<bool>(&script(
            r#"let copy = packet_hex(
                    "ipv4", pkt.to_hex()
                );
                copy.to_hex() == pkt.to_hex()"#,
        ))
        .unwrap();

    assert!(result);
}

#[test]
fn raw_replace() {
    let packet = engine()
        .eval::<NativePacket>(&script(
            "pkt.replace(28, 2, blob(2, 170));
             pkt",
        ))
        .unwrap();

    assert_eq!(&packet.bytes()[28..30], &[170, 170],);
}

#[test]
fn dependency_resolution() {
    let packet = engine()
        .eval::<NativePacket>(&script(
            "pkt.replace(32, 0, blob(2, 170));
             pkt.resolve();
             pkt",
        ))
        .unwrap();

    assert_eq!(&packet.bytes()[2..4], &[0, 34],);
}

#[test]
fn normalize_packet() {
    let packet = engine()
        .eval::<NativePacket>(&script(
            "pkt.replace(10, 2, blob(2, 0));
             pkt.normalize();
             pkt",
        ))
        .unwrap();

    assert_ne!(&packet.bytes()[10..12], &[0, 0],);
}

#[test]
fn loop_manipulation() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "for n in 1..5 {
                     pkt.set(0, \"ttl\", n);
                 }
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        4,
    );
}

#[test]
fn conditional_packet_manipulation() {
    assert_eq!(
        engine()
            .eval::<INT>(&script(
                "if pkt.get(0, \"ttl\") == 64 {
                     pkt.set(0, \"ttl\", 20);
                 }
                 pkt.get(0, \"ttl\")"
            ))
            .unwrap(),
        20,
    );
}

#[test]
fn native_packet_persistent_scope() {
    let engine = engine();

    let mut scope = Scope::new();

    let _ = engine
        .eval_with_scope::<Dynamic>(&mut scope, BUILD)
        .unwrap();

    let _ = engine
        .eval_with_scope::<Dynamic>(&mut scope, "pkt.set(0, \"ttl\", 15);")
        .unwrap();

    assert_eq!(
        engine
            .eval_with_scope::<INT>(&mut scope, "pkt.get(0, \"ttl\")",)
            .unwrap(),
        15,
    );
}

#[test]
fn packet_print() {
    let _ = engine().eval::<Dynamic>(&script("print(pkt);")).unwrap();
}

#[test]
fn packet_println_alias() {
    let _ = engine().eval::<Dynamic>(&script("println(pkt);")).unwrap();
}

#[test]
fn print_integer_alias() {
    let _ = engine().eval::<Dynamic>("println(123);").unwrap();
}

#[test]
fn print_string_alias() {
    let _ = engine().eval::<Dynamic>("println(\"RScapy\");").unwrap();
}

#[test]
fn packet_string_conversion() {
    let text = engine().eval::<String>(&script("pkt.to_string()")).unwrap();

    assert!(!text.is_empty());
}
