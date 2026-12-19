use rscapy_script::interactive_runtime::InteractiveRuntime;

const BUILD: &str = r#"
let pkt = (
    IP("192.0.2.1","192.0.2.2")
    / UDP(49152,9000)
    / Raw("request")
).build();

let reply = (
    IP("192.0.2.2","192.0.2.1")
    / UDP(9000,49152)
    / Raw("response")
).build();

let candidates = PacketList();
candidates.push(reply);
"#;

fn runtime() -> InteractiveRuntime {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(BUILD);

    assert!(result.success, "{}", result.output);

    runtime
}

#[test]
fn answers_matches_udp() {
    let mut runtime = runtime();

    let result = runtime.submit("answers(reply,pkt)");

    assert!(result.success);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn response_set_contains_match() {
    let mut runtime = runtime();

    let result = runtime.submit("let result = sr_memory(pkt,candidates); result.answered");

    assert!(result.success);
    assert_eq!(result.output.trim(), "1");
}

#[test]
fn response_set_counts_unmatched() {
    let mut runtime = runtime();

    let result = runtime
        .submit("candidates.push(pkt); let result = sr_memory(pkt,candidates); result.unmatched");

    assert!(result.success);
    assert_eq!(result.output.trim(), "1");
}

#[test]
fn response_set_returns_packet_list() {
    let mut runtime = runtime();

    let result = runtime.submit(
        "let result = sr_memory(pkt,candidates); let replies = result.responses(); replies.length",
    );

    assert!(result.success);
    assert_eq!(result.output.trim(), "1");
}

#[test]
fn first_response_is_native_packet() {
    let mut runtime = runtime();

    let result =
        runtime.submit(r#"let response = sr1_memory(pkt,candidates); haslayer(response,"udp")"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn missing_response_returns_unit() {
    let mut runtime = runtime();

    let result = runtime.submit("candidates.clear(); sr1_memory(pkt,candidates) == ()");

    assert!(result.success);
    assert_eq!(result.output.trim(), "true");
}

#[test]
fn response_set_is_offline() {
    let mut runtime = runtime();

    let result = runtime.submit("let result = sr_memory(pkt,candidates); result.summary()");

    assert!(result.success);

    assert!(result.output.contains("Network transmissions: 0"));

    assert!(!runtime.network_armed());
}

#[test]
fn response_api_discoverable() {
    let runtime = runtime();

    assert!(
        runtime
            .complete("sr_memory")
            .iter()
            .any(|name| name == "sr_memory")
    );
}
