use rscapy_script::interactive_runtime::InteractiveRuntime;

const DRAFT: &str = r#"
    let draft = PacketDraft();

    add_layer(draft,"ipv4",#{
        src: ipv4_bytes("192.0.2.1"),
        dst: ipv4_bytes("192.0.2.2")
    });

    add_layer(draft,"udp",#{
        sport: 49152,
        dport: 9000
    });

    set_payload(draft,"Hello");
"#;

#[test]
fn generic_draft_builds_in_runtime() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(DRAFT);

    assert!(result.success, "{}", result.output);

    let result = runtime.submit("let pkt = build(draft); print(pkt.length);");

    assert!(result.success, "{}", result.output);

    assert_eq!(result.output.trim(), "33");
}

#[test]
fn draft_field_edit_is_typed() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(DRAFT).success);

    let result = runtime.submit(
        r#"
        setfieldval(draft,0,"ttl",32);
        let pkt = build(draft);
        print(getfieldval(pkt,0,"ttl"));
        "#,
    );

    assert!(result.success, "{}", result.output);

    assert_eq!(result.output.trim(), "32");
}

#[test]
fn invalid_typed_edits_fail_at_assignment_and_preserve_scope() {
    let mut runtime = InteractiveRuntime::new();
    assert!(runtime.submit(DRAFT).success);
    assert!(runtime.submit(r#"setfieldval(draft,0,"ttl",255);"#).success);
    for source in [
        r#"setfieldval(draft,0,"ttl",256);"#,
        r#"setfieldval(draft,0,"ttl",false);"#,
        r#"setfieldval(draft,0,"src",hex_bytes("00"));"#,
    ] {
        let result = runtime.submit(source);
        assert!(!result.success);
        assert!(result.output.contains("ipv4."), "{}", result.output);
    }
    let result = runtime.submit(r#"let pkt = build(draft); pkt.getfieldval("ttl")"#);
    assert_eq!(result.output.trim(), "255");
}

#[test]
fn draft_payload_can_be_removed() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(DRAFT).success);

    let result = runtime.submit(
        r#"
        remove_payload(draft);
        let pkt = build(draft);
        print(pkt.length);
        "#,
    );

    assert!(result.success, "{}", result.output);

    assert_eq!(result.output.trim(), "28");
}

#[test]
fn apply_draft_preserves_packet_undo() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(DRAFT).success);

    let result = runtime.submit(
        r#"
        let pkt = build(draft);
        let before = hexstr(pkt);
        set_payload(draft,"New payload");
        apply_draft(pkt,draft);
        print(hexstr(pkt)!=before);
        let undone = pkt.undo();
        print(undone && hexstr(pkt)==before);
        "#,
    );

    assert!(result.success, "{}", result.output);

    assert_eq!(
        result.output.lines().collect::<Vec<_>>(),
        vec!["true", "true"],
    );
}

#[test]
fn draft_rejects_negative_index() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(DRAFT).success);

    assert!(!runtime.submit("remove_layer(draft,-1)").success);
}

#[test]
fn generic_build_needs_no_network_permission() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(DRAFT).success);

    assert!(runtime.submit("let pkt = build(draft);").success);

    assert!(!runtime.network_armed());
}
