use rscapy_script::evaluator::ScriptEngine;

#[test]
fn arithmetic() {
    let mut engine = ScriptEngine::new();

    let value = engine.eval("40 + 2").unwrap();

    assert_eq!(value.to_string(), "42");
}

#[test]
fn persistent_script_scope() {
    let mut engine = ScriptEngine::new();

    let _ = engine.eval("let value = 42;").unwrap();

    assert_eq!(engine.eval("value").unwrap().to_string(), "42");
}

#[test]
fn script_checksum() {
    let mut engine = ScriptEngine::new();

    engine.set_bytes("packet", vec![0x12, 0x34]);

    assert_eq!(
        engine.eval("checksum(packet)").unwrap().to_string(),
        "60875"
    );
}

#[test]
fn invalid_script() {
    let mut engine = ScriptEngine::new();

    assert!(engine.eval("let =").is_err());
}
