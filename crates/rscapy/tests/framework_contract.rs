use rscapy::prelude::*;

fn configured() -> Framework {
    let mut catalog = Catalog::standard().unwrap();
    catalog.register_alias("local_header", "UDP").unwrap();
    catalog.bind_link_type(147, "local_header").unwrap();
    Framework::new(catalog).unwrap()
}

const HEADER: [u8; 8] = [0, 1, 0, 2, 0, 8, 0, 0];

#[test]
fn aliases_and_link_types_cannot_shadow_or_overwrite() {
    let mut c = configured().catalog().clone();
    for name in ["Local_Header", "IP", "raw", "udp", "bad name"] {
        assert!(c.register_alias(name, "tcp").is_err());
    }
    assert!(c.register_alias("unused", "absent").is_err());
    for link in [-1, 12, 101, 147, 65536] {
        assert!(c.bind_link_type(link, "tcp").is_err());
    }
    assert_eq!(c.capture_protocol(147, &HEADER).unwrap(), "udp");
    assert_eq!(
        c.protocol_metadata("LOCAL_HEADER").unwrap().id.as_str(),
        "udp"
    );
    assert!(
        Catalog::standard()
            .unwrap()
            .capture_protocol(147, &HEADER)
            .is_err()
    );
}

#[test]
fn invalid_configuration_is_rejected_before_use() {
    let mut c = Catalog::standard().unwrap();
    c.limits.max_layers = 0;
    assert!(Framework::new(c).is_err());
    let mut c = Catalog::standard().unwrap();
    c.bindings
        .try_bind(
            BindingKey {
                parent: ProtocolId::new("udp").unwrap(),
                field: "missing".into(),
                value: 1,
            },
            ProtocolId::new("udp").unwrap(),
        )
        .unwrap();
    assert!(Framework::new(c).is_err());
}

#[test]
fn scopes_restore_after_unwind_and_do_not_leak_to_workers() {
    let app = configured();
    let local = || Packet::from_bytes("local_header", &HEADER).is_ok();
    assert!(!local());
    app.run(|| {
        assert!(local());
        let result = std::panic::catch_unwind(|| {
            Framework::standard().unwrap().run(|| {
                assert!(!local());
                panic!("test scope cleanup");
            });
        });
        assert!(result.is_err());
        assert!(local());
        let worker = app.clone();
        std::thread::spawn(move || {
            assert!(!local());
            assert!(worker.run(local));
            assert!(!local());
        })
        .join()
        .unwrap();
    });
    assert!(!local());
}

#[test]
fn workbench_and_draft_use_canonical_ids() {
    let app = configured();
    app.run(|| {
        let mut bench = rscapy::packet::standard::interactive::Workbench::default();
        bench.load("local_header", HEADER.to_vec()).unwrap();
        assert_eq!(bench.protocol(), "udp");
        assert!(bench.inspect().unwrap().contains("sport"));
        let packet = Packet::from_bytes("local_header", &HEADER).unwrap();
        assert!(packet.haslayer("LOCAL_HEADER"));
        let mut draft = PacketDraft::new();
        draft
            .push_layer(app.catalog(), "local_header", Fields::new())
            .unwrap();
        assert_eq!(draft.layers()[0].protocol.as_str(), "udp");
    });
}

#[cfg(feature = "scripting")]
#[test]
fn script_engines_keep_distinct_configurations() {
    use rscapy::script::evaluator::ScriptEngine;
    let mut custom = ScriptEngine::with_framework(configured());
    let mut builtin = ScriptEngine::with_framework(Framework::standard().unwrap());
    let source = r#"let pkt = packet_hex("local_header", "0001000200080000"); pkt.haslayer("local_header") && ls("local_header").contains("sport") && help("local_header").contains("sport")"#;
    assert!(custom.eval(source).unwrap().as_bool().unwrap());
    assert!(configured().run(|| builtin.eval(source)).is_err());
    assert!(
        custom
            .eval("pkt.show().contains(\"sport\")")
            .unwrap()
            .as_bool()
            .unwrap()
    );
}

#[cfg(all(feature = "scripting", feature = "pcap"))]
#[test]
fn capture_inspection_uses_custom_root() {
    use rscapy::script::interactive_runtime::InteractiveRuntime;
    let record = CaptureRecord {
        seconds: 1,
        microseconds: 0,
        original_length: 8,
        captured_length: 8,
        link_type: 147,
        data: HEADER.to_vec(),
    };
    let mut runtime = InteractiveRuntime::new();
    assert!(runtime.inspect_live_record(&record).is_err());
    configured().run(|| {
        runtime.inspect_live_record(&record).unwrap();
        let (bytes, layers) = runtime.inspected_snapshot().unwrap();
        assert_eq!(bytes, HEADER);
        assert_eq!(layers[0].protocol, "udp");
    });
}
