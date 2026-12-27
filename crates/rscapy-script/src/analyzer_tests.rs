use super::*;

#[test]
fn one_shot_and_path_bound() {
    let mut engine = Engine::new();
    let grant = install(&mut engine, |path| match path {
        "-i any.pcap" => Ok(()),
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
