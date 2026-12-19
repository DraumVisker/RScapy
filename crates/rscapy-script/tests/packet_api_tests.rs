use rhai::Engine;

use rscapy_script::packet_api;

#[test]
fn rhai_packet_clone() {
    let mut engine = Engine::new();

    packet_api::register(&mut engine);

    let result = engine
        .eval::<i64>("let p = blob(4); packet_clone(p).len()")
        .unwrap();

    assert_eq!(result, 4);
}

#[test]
fn rhai_packet_compare() {
    let mut engine = Engine::new();

    packet_api::register(&mut engine);

    let result = engine
        .eval::<String>("packet_compare(blob(2), blob(4))")
        .unwrap();

    assert!(result.contains("Changed positions: 2"));
}

#[test]
fn rhai_packet_edit() {
    let mut engine = Engine::new();

    packet_api::register(&mut engine);

    let result = engine
        .eval::<String>("packet_edit_hex(blob(4), 1, 2, blob(1))")
        .unwrap();

    assert_eq!(result, "000000",);
}

#[test]
fn rhai_negative_offset_rejected() {
    let mut engine = Engine::new();

    packet_api::register(&mut engine);

    let result = engine
        .eval::<String>("packet_edit_hex(blob(4), -1, 2, blob(1))")
        .unwrap();

    assert!(result.starts_with("ERROR:"));
}
