use rscapy_script::interactive_runtime::InteractiveRuntime;

#[test]
fn unarmed_capture_is_rejected() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"sniff("lo","udp",1,100)"#);

    assert!(!result.success);

    assert!(result.output.contains("Live capture disabled"));
}

#[test]
fn invalid_capture_consumes_permission() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    let result = runtime.submit(r#"sniff("lo","udp",0,100)"#);

    assert!(!result.success);

    assert!(!runtime.network_armed());
}

#[test]
fn capture_is_discoverable() {
    let runtime = InteractiveRuntime::new();

    assert!(runtime.complete("sniff").iter().any(|name| name == "sniff"));

    assert!(
        runtime
            .complete("rdpcap")
            .iter()
            .any(|name| name == "rdpcap")
    );
}

#[test]
fn empty_capture_panel_has_help() {
    let runtime = InteractiveRuntime::new();

    assert!(runtime.capture_summary().contains("No capture loaded"));
}
