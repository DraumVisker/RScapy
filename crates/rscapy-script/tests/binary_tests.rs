use rscapy_script::evaluator::ScriptEngine;

#[test]
fn script_binary_construction() {
    let mut engine = ScriptEngine::new();

    let value = engine.eval(r#"byte_length(bytes("01 02 03"))"#).unwrap();

    assert_eq!(value.to_string(), "3");
}

#[test]
fn script_invalid_hex() {
    let mut engine = ScriptEngine::new();

    assert!(engine.eval(r#"bytes("invalid")"#).is_err());
}
