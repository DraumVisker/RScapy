use rscapy_script::{evaluator::ScriptEngine, interactive_runtime::InteractiveRuntime};

// A directory cannot pass snapshot validation, even if authorization regresses.
const CALL: &str = r#"wireshark("/")"#;
const DENIED: &str = "one-shot host authorization";

#[test]
fn packet_grants_are_distinct_and_expire_with_the_submission() {
    let mut engine = ScriptEngine::new();
    let mut runtime = InteractiveRuntime::new();
    let empty = "wireshark(PacketList())";
    for source in [
        "42",
        "let =",
        "throw 1;",
        CALL,
        &" ".repeat(1024 * 1024 + 1),
    ] {
        engine.authorize_wireshark_packets_once();
        runtime.authorize_wireshark_packets_once();
        assert_eq!(engine.eval(source).is_ok(), source == "42");
        assert_eq!(runtime.submit(source).success, source == "42");
        assert!(engine.eval(empty).unwrap_err().contains(DENIED));
        assert!(runtime.submit(empty).output.contains(DENIED));
    }
    engine.authorize_wireshark_packets_once();
    assert!(engine.eval(empty).unwrap_err().contains("empty capture"));
    runtime.authorize_wireshark_packets_once();
    assert!(!runtime.network_armed());
    let result =
        runtime.submit(r#"try {wireshark(PacketList());} catch(e) {} wireshark(PacketList())"#);
    assert!(
        !result.success && result.output.contains(DENIED),
        "{}",
        result.output
    );
    runtime.arm_network();
    assert!(runtime.submit(empty).output.contains(DENIED));
}

#[test]
fn grants_expire_on_every_submission_exit() {
    let mut standalone = ScriptEngine::new();
    let mut interactive = InteractiveRuntime::new();
    assert!(standalone.eval(CALL).unwrap_err().contains(DENIED));
    for source in ["42", "let =", "throw 42;", &" ".repeat(1024 * 1024 + 1)] {
        standalone.authorize_wireshark_once("/");
        interactive.authorize_wireshark_once("/");
        assert_eq!(standalone.eval(source).is_ok(), source == "42");
        assert_eq!(interactive.submit(source).success, source == "42");
        assert!(standalone.eval(CALL).unwrap_err().contains(DENIED));
        assert!(interactive.submit(CALL).output.contains(DENIED));
    }
}

#[test]
fn exact_grant_reaches_viewer_checks_only_once() {
    let mut standalone = ScriptEngine::new();
    let mut interactive = InteractiveRuntime::new();
    for path in ["//", "/"] {
        standalone.authorize_wireshark_once(path);
        interactive.authorize_wireshark_once(path);
        assert_eq!(
            standalone.eval(CALL).unwrap_err().contains(DENIED),
            path != "/"
        );
        let result = interactive.submit(CALL);
        assert!(!result.success);
        assert_eq!(result.output.contains(DENIED), path != "/");
        assert!(standalone.eval(CALL).unwrap_err().contains(DENIED));
        assert!(interactive.submit(CALL).output.contains(DENIED));
    }
}

#[test]
fn network_grants_are_not_viewer_grants() {
    let mut runtime = InteractiveRuntime::new();
    runtime.arm_network();
    let call = CALL;
    assert!(
        runtime
            .submit(call)
            .output
            .contains("one-shot host authorization")
    );
    runtime.authorize_wireshark_once("/");
    assert!(!runtime.network_armed());
    runtime.submit("42");
    assert!(
        runtime
            .submit(call)
            .output
            .contains("one-shot host authorization")
    );
}
