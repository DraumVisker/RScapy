use super::*;

#[test]
fn one_shot_and_path_bound() {
    let mut engine = Engine::new();
    let grant = install(&mut engine, |input| match input {
        Input::File(path) if path == "-i any.pcap" => Ok(()),
        _ => Err("mock launch failed".into()),
    });
    let call = r#"wireshark("-i any.pcap")"#;
    assert!(engine.eval::<()>(call).is_err());
    grant.authorize_once("other.pcap");
    assert!(engine.eval::<()>(call).is_err());
    assert!(
        engine
            .eval::<()>(r#"wireshark("other.pcap")"#)
            .unwrap_err()
            .to_string()
            .contains("authorization")
    );
    grant.authorize_once("-i any.pcap");
    engine.eval::<()>(call).unwrap();
    assert!(engine.eval::<()>(call).is_err());
    grant.authorize_once("other.pcap");
    assert!(
        engine
            .eval::<()>(r#"wireshark("other.pcap")"#)
            .unwrap_err()
            .to_string()
            .contains("mock launch failed")
    );
    assert!(
        engine
            .eval::<()>(r#"wireshark("other.pcap")"#)
            .unwrap_err()
            .to_string()
            .contains("authorization")
    );
}

#[test]
fn memory_viewer_receives_the_checked_capture_once() {
    let mut engine = Engine::new();
    crate::packet_api::register(&mut engine);
    let grant = install(&mut engine, |input| {
        let Input::Packets(capture) = input else {
            panic!("unexpected path")
        };
        assert_eq!(capture.len(), 2);
        assert_eq!(capture.get(0)?.link_type, 101);
        assert_eq!(capture.get(0)?.data[28..], *b"Hi");
        assert_eq!(capture.get(1)?.data[28..], *b"OK");
        Ok(())
    });
    let call = r#"
        let a=build(IP()/UDP()/Raw("Hi"));
        let b=build(IP()/UDP()/Raw("OK"));
        wireshark(PacketList([a,b]))
    "#;
    grant.authorize_packets_once();
    engine.run(call).unwrap();
    assert!(engine.run(call).is_err());
    grant.authorize_once("unused.pcap");
    assert!(engine.run(call).is_err());
    for bad in [
        r#"wireshark("unused.pcap")"#,
        "wireshark(PacketList())",
        "wireshark(42)",
    ] {
        grant.authorize_packets_once();
        assert!(engine.run(bad).is_err());
        assert!(
            engine
                .run(call)
                .unwrap_err()
                .to_string()
                .contains("one-shot")
        );
    }
}
