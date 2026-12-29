use rscapy_script::evaluator::ScriptEngine;

#[test]
fn output_handler_is_local_and_replaceable_without_resetting_scope() {
    use std::{cell::RefCell, rc::Rc};

    let messages = Rc::new(RefCell::new(Vec::new()));
    let sink = Rc::clone(&messages);
    let mut engine = ScriptEngine::new();
    engine.on_output(move |line| sink.borrow_mut().push(line.to_string()));
    let result = engine
        .eval("let x = 42; print(x);\ndebug(x); x + 1")
        .unwrap();
    assert_eq!(result.as_int().unwrap(), 43);
    assert_eq!(*messages.borrow(), ["42", "2:1 | 42"]);

    engine.on_output(|_| {});
    let _ = engine.eval("print(x); debug(x);").unwrap();
    assert_eq!(messages.borrow().len(), 2);
}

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
