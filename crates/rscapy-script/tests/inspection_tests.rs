use rscapy_script::evaluator::ScriptEngine;

#[test]
fn inspect_hex_from_script() {
    let mut engine = ScriptEngine::new();

    let result = engine
        .eval(r#"inspect_hex("udp", "0035123400080000")"#)
        .unwrap();

    assert!(result.to_string().contains("Source port"));
}

#[test]
fn inspect_blob_from_script() {
    let mut engine = ScriptEngine::new();

    engine.set_bytes("packet", vec![0, 53, 18, 52, 0, 8, 0, 0]);

    let result = engine.eval(r#"inspect_packet("udp", packet)"#).unwrap();

    assert!(result.to_string().contains("Destination port"));
}

#[test]
fn malformed_script_packet() {
    let mut engine = ScriptEngine::new();

    let result = engine.eval(r#"inspect_hex("ethernet", "0102")"#).unwrap();

    assert!(result.to_string().contains("Analysis failed"));
}
