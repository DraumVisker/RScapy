use rscapy_script::interactive_runtime::InteractiveRuntime;

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Workspace")
    ).build();
"#;

#[test]
fn selected_packet_exposes_layer_count() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert_eq!(runtime.inspected_layer_count(), 2,);
}

#[test]
fn layer_description_exposes_offset() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let layer = runtime.inspected_layer(1).unwrap();

    assert!(layer.contains("udp"));

    assert!(layer.contains("offset=20"));

    assert!(layer.contains("length=8"));
}

#[test]
fn layer_hex_preserves_absolute_offset() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let hex = runtime.inspected_layer_hex(1).unwrap();

    assert!(hex.contains("00000014"));
}

#[test]
fn invalid_layer_is_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(runtime.inspected_layer_hex(99).is_err());
}

#[test]
fn missing_capture_is_safe() {
    let mut runtime = InteractiveRuntime::new();

    assert_eq!(runtime.capture_count(), 0);

    assert!(runtime.select_capture_packet(0).is_err());
}
