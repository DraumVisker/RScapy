use rscapy_script::interactive_runtime::InteractiveRuntime;

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

const IPV6: &str = r#"
    let pkt = (
        IPv6("2001:db8::1","2001:db8::2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

#[test]
fn layer_map_contains_protocol() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(r#"let layer = getlayer(pkt,"udp"); print(layer.protocol);"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "udp");
}

#[test]
fn typed_layer_map_contains_port() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(r#"let layer = getlayer(pkt,1); print(layer.fields.dport);"#);

    assert!(result.success);

    assert_eq!(result.output.trim(), "9000");
}

#[test]
fn field_read_returns_integer() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(r#"print(getfieldval(pkt,1,"dport"));"#);

    assert!(result.success);

    assert_eq!(result.output.trim(), "9000");
}

#[test]
fn field_edit_can_be_undone() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(
        r#"
        let old = hexstr(pkt);
        setfieldval(pkt,0,"ttl",32);
        print(getfieldval(pkt,0,"ttl")==32);
        let undone = pkt.undo();
        print(undone && hexstr(pkt)==old);
        "#,
    );

    assert!(result.success);

    assert_eq!(
        result.output.lines().collect::<Vec<_>>(),
        vec!["true", "true"],
    );
}

#[test]
fn invalid_edit_keeps_original_packet() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(runtime.submit("let original = hexstr(pkt);").success);

    assert!(!runtime.submit(r#"setfieldval(pkt,0,"ttl",256);"#).success);

    let result = runtime.submit("print(hexstr(pkt)==original);");

    assert!(result.success);

    assert_eq!(result.output.trim(), "true");
}

#[test]
fn ipv6_extension_insert_and_undo() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(IPV6).success);

    let result = runtime.submit(
        r#"
        let before = pkt.length;
        add_extension(pkt,"hop");
        print(pkt.length==before+8);
        print(haslayer(pkt,"ipv6_hop"));
        let undone = pkt.undo();
        print(undone && pkt.length==before);
        "#,
    );

    assert!(result.success, "{}", result.output,);

    assert_eq!(
        result.output.lines().collect::<Vec<_>>(),
        vec!["true", "true", "true"],
    );
}

#[test]
fn ipv6_extension_remove_roundtrip() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(IPV6).success);

    let result = runtime.submit(
        r#"
        let before = hexstr(pkt);
        add_extension(pkt,"destination");
        remove_extension(pkt,0);
        print(hexstr(pkt)==before);
        "#,
    );

    assert!(result.success, "{}", result.output,);

    assert_eq!(result.output.trim(), "true");
}

#[test]
fn layer_byte_extraction() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("let header = layer_bytes(pkt,1); print(header.len());");

    assert!(result.success);

    assert_eq!(result.output.trim(), "8");
}

#[test]
fn field_and_layer_api_stays_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    assert!(runtime.submit(r#"setfieldval(pkt,0,"ttl",16);"#).success);

    assert!(!runtime.network_armed());
}
