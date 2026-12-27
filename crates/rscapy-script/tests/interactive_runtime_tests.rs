use rscapy_script::interactive_runtime::{InteractiveRuntime, MAX_HISTORY, MAX_SOURCE};

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

#[test]
fn runtime_persistent_variables() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit("let value = 42;").success);

    let result = runtime.submit("value");

    assert!(result.success);
    assert_eq!(result.output.trim(), "42");
}

#[test]
fn runtime_captures_print() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"print("hello");"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "hello");
}

#[test]
fn runtime_captures_println() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"println("hello");"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "hello");
}

#[test]
fn runtime_captures_integer_println() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit("println(42);");

    assert!(result.success);
    assert_eq!(result.output.trim(), "42");
}

#[test]
fn runtime_captures_packet_println() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("println(pkt);");

    assert!(result.success);
    assert!(result.output.contains("33 bytes"));
}

#[test]
fn runtime_packet_inspection() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let output = runtime.inspect("pkt").unwrap();

    assert!(output.contains("TRANSPORT_CHECKSUM_VALID"));
}

#[test]
fn runtime_packet_hex() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let output = runtime.hex("pkt").unwrap();

    assert!(output.contains("45"));
}

#[test]
fn runtime_missing_packet() {
    let runtime = InteractiveRuntime::new();

    assert!(runtime.inspect("missing").is_err());
}

#[test]
fn runtime_packet_manipulation() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(runtime.submit(r#"pkt.set(0,"ttl",32);"#).success);

    let result = runtime.submit(r#"pkt.get(0,"ttl")"#);

    assert_eq!(result.output.trim(), "32");
}

#[test]
fn runtime_failed_command_history() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit("unknown_function();");

    assert!(!result.success);
    assert_eq!(runtime.history().len(), 1);
    assert!(!runtime.history()[0].success);
}

#[test]
fn runtime_multiline_history() {
    let mut runtime = InteractiveRuntime::new();

    let source = ["let x = 10;", "let y = 20;", "print(x+y);"].join(&char::from(10).to_string());

    assert!(runtime.submit(&source).success);

    assert_eq!(runtime.history()[0].source, source);
}

#[test]
fn runtime_source_limit() {
    let mut runtime = InteractiveRuntime::new();

    assert!(!runtime.submit(&"x".repeat(MAX_SOURCE + 1)).success);
}

#[test]
fn runtime_operation_limit() {
    let mut runtime = InteractiveRuntime::new();

    assert!(!runtime.submit("while true {}").success);
}

#[test]
fn runtime_history_limit() {
    let mut runtime = InteractiveRuntime::new();

    for _ in 0..MAX_HISTORY + 5 {
        assert!(runtime.submit("1+1").success);
    }

    assert_eq!(runtime.history().len(), MAX_HISTORY);
}

#[test]
fn runtime_completion() {
    let runtime = InteractiveRuntime::new();

    assert_eq!(runtime.complete("hexstr"), vec!["hexstr"],);
}

#[test]
fn runtime_callable_api_completion() {
    let runtime = InteractiveRuntime::new();
    for name in [
        "send",
        "sendpfast",
        "bridge_and_sniff",
        "wireshark",
        "srploop",
    ] {
        assert!(
            runtime.complete(&name[..2]).iter().any(|item| item == name),
            "{name}"
        );
    }
}

#[test]
fn runtime_api_help() {
    let runtime = InteractiveRuntime::new();

    assert!(runtime.api_help().contains("send(packet)"));
    assert!(runtime.api_help().contains("Registered protocols:"));
    assert!(runtime.api_help().contains("sendpfast(packets)"));
}

#[test]
fn runtime_packet_list() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(
        "let items = PacketList();
         items.push(pkt);
         items.length",
    );

    assert!(result.success);
    assert_eq!(result.output.trim(), "1");
}
