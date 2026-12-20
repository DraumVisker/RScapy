use rscapy_script::interactive_runtime::InteractiveRuntime;

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Alpha10")
    ).build();
"#;

#[test]
fn snapshot_contains_bytes_and_layers() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let (bytes, layers) = runtime.inspected_snapshot().unwrap();

    assert_eq!(bytes.len(), 35);
    assert_eq!(layers.len(), 2);

    assert_eq!(layers[0].offset, 0);
    assert_eq!(layers[1].offset, 20);
    assert_eq!(layers[1].length, 8);
}

#[test]
fn missing_snapshot_is_rejected() {
    let runtime = InteractiveRuntime::new();

    assert!(runtime.inspected_snapshot().is_err());
}

#[test]
fn snapshot_uses_selected_variable() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(
        runtime
            .submit(
                r#"
            let selected = pkt;
            let inspect_target = "selected";
            "#
            )
            .success
    );

    assert_eq!(runtime.inspection_target(), "selected");

    assert!(runtime.inspected_snapshot().is_ok());
}
