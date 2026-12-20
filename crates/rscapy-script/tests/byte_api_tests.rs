use rscapy_script::interactive_runtime::InteractiveRuntime;

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

#[test]
fn byte_slice_available_in_runtime() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("let part = slice_bytes(pkt,28,5); print(part.len());");

    assert!(result.success);
    assert_eq!(result.output.trim(), "5");
}

#[test]
fn byte_replace_is_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(
        r#"
        let part = slice_bytes(pkt,28,5);
        let edited = replace_bytes(pkt,28,5,part);
        print(edited.summary());
        "#,
    );

    assert!(result.success);
    assert!(!runtime.network_armed());
}

#[test]
fn negative_offset_is_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(!runtime.submit("slice_bytes(pkt,-1,1)").success);
}
