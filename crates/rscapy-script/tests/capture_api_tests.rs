use rscapy_script::interactive_runtime::InteractiveRuntime;

#[test]
fn custom_capture_roundtrips_with_only_the_selected_catalog() {
    use rscapy_packet::standard::{catalog::Catalog, framework::Framework};
    use rscapy_pcap::{collection::CaptureCollection, reader::CaptureRecord};
    use rscapy_script::evaluator::ScriptEngine;

    let dir = tempfile::tempdir().unwrap();
    let mut catalog = Catalog::standard().unwrap();
    catalog.bind_link_type(147, "udp").unwrap();
    let framework = Framework::new(catalog).unwrap();
    let mut capture = CaptureCollection::default();
    let data = vec![0, 1, 0, 2, 0, 8, 0, 0];
    capture
        .push(CaptureRecord {
            seconds: 123,
            microseconds: 456789,
            link_type: 147,
            captured_length: 8,
            original_length: 12,
            data: data.clone(),
        })
        .unwrap();
    let source = dir.path().join("source.pcapng");
    assert!(capture.write_pcapng(&source).is_err());
    assert!(capture.write_pcap(&source).is_err());
    assert!(!source.exists());
    capture
        .write_pcapng_with_links(&source, framework.catalog().link_types())
        .unwrap();
    for writer in ["wrpcap", "wrpcapng"] {
        let output = dir.path().join(writer);
        let script = format!(
            "let cap = rdpcap({source:?}); {writer}({output:?}, cap); cap[0].haslayer(\"udp\")"
        );
        let mut builtin = ScriptEngine::with_framework(Framework::standard().unwrap());
        assert!(
            builtin
                .eval(&script)
                .unwrap_err()
                .contains("Unsupported export link type")
        );
        assert!(!output.exists());
        let mut custom = ScriptEngine::with_framework(framework.clone());
        assert!(custom.eval(&script).unwrap().as_bool().unwrap());
        let loaded = CaptureCollection::read(&output).unwrap();
        let record = loaded.get(0).unwrap();
        assert_eq!(
            (record.link_type, record.seconds, record.microseconds),
            (147, 123, 456789)
        );
        assert_eq!((record.captured_length, record.original_length), (8, 12));
        assert_eq!(record.data, data);
    }
}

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
