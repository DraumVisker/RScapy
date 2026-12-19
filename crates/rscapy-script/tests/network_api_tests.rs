use rscapy_script::{interactive_runtime::InteractiveRuntime, network_api::LivePermission};

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

#[test]
fn permission_disabled_by_default() {
    let permission = LivePermission::default();

    assert!(!permission.is_armed());
    assert!(!permission.consume());
}

#[test]
fn permission_is_single_use() {
    let permission = LivePermission::default();

    permission.arm();

    assert!(permission.consume());
    assert!(!permission.consume());
}

#[test]
fn permission_shared_between_clones() {
    let permission = LivePermission::default();

    let other = permission.clone();

    permission.arm();

    assert!(other.consume());
    assert!(!permission.is_armed());
}

#[test]
fn permission_can_be_revoked() {
    let permission = LivePermission::default();

    permission.arm();
    permission.revoke();

    assert!(!permission.consume());
}

#[test]
fn preview_is_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send_preview(pkt)");

    assert!(result.success);
    assert!(result.output.contains("PREVIEW"));
    assert!(result.output.contains("Packets: 0"));
}

#[test]
fn memory_transport_is_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send_memory(pkt)");

    assert!(result.success);
    assert!(result.output.contains("MEMORY"));
    assert!(result.output.contains("Bytes: 33"));
}

#[test]
fn unarmed_live_send_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(r#"sendp(pkt, "eth0")"#);

    assert!(!result.success);
    assert!(result.output.contains("Live transmission disabled"));
}

#[test]
fn live_permission_expires_after_submission() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    assert!(runtime.network_armed());

    assert!(runtime.submit("1+1").success);

    assert!(!runtime.network_armed());
}

#[test]
fn live_permission_expires_on_error() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    assert!(!runtime.submit("unknown_function()").success);

    assert!(!runtime.network_armed());
}

#[test]
fn raw_ip_cannot_use_ethernet_sender() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    runtime.arm_network();

    let result = runtime.submit(r#"sendp(pkt, "eth0")"#);

    assert!(!result.success);

    assert!(result.output.contains("sendp requires an Ethernet frame"));

    assert!(!runtime.network_armed());
}

#[test]
fn layer_three_send_is_partial() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"api_status("send")"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "partial");
}

#[test]
fn ipv4_send_unarmed_is_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send(pkt)");

    assert!(!result.success);

    assert!(result.output.contains("Live transmission disabled"));
}

#[test]
fn unsupported_send_consumes_shared_permission() {
    let mut runtime = InteractiveRuntime::new();

    assert!(
        runtime
            .submit(r#"let v6 = (IPv6("2001:db8::1", "2001:db8::2") / UDP(1,2)).build();"#)
            .success
    );

    runtime.arm_network();

    let result = runtime.submit("send(v6)");

    assert!(!result.success);

    assert!(result.output.contains("requires raw IPv4"));

    runtime.arm_network();

    let result = runtime.submit(r#"try { send(v6); } catch (err) { print(err); } sendp(v6, "lo")"#);

    assert!(!result.success);

    assert!(result.output.contains("Live transmission disabled"));
}
