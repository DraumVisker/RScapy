use rscapy_script::interactive_runtime::InteractiveRuntime;
use std::fs;

#[test]
fn script_exports_graphical_dissection() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(
        r#"
        let pkt = (
            IP("192.0.2.10","192.0.2.20")
            / UDP(51000,9000)
            / Raw("demo")
        ).build();
        "#,
    );

    assert!(result.success, "{}", result.output);

    let snapshot = runtime.dissection_snapshot().unwrap();

    assert_eq!(snapshot.bytes.len(), 32);
    assert!(!snapshot.fields.is_empty());

    assert!(snapshot.fields.iter().any(|field| {
        field.name == "ttl" && field.bit_offset == Some(64) && field.bit_length == Some(8)
    }));

    let dir = tempfile::tempdir().unwrap();

    let path = dir.path().join("diagram.svg");

    let result = runtime.submit(&format!("pkt.svgdump({path:?});"));

    assert!(result.success, "{}", result.output);

    let svg = fs::read_to_string(&path).unwrap();

    assert!(svg.contains("ipv4.ttl"));
    assert!(svg.contains("<path"));

    let duplicate = runtime.submit(&format!("pkt.svgdump({path:?});"));

    assert!(!duplicate.success);
}

#[test]
fn applying_to_a_constant_is_rejected_without_changing_the_workspace() {
    let mut runtime = InteractiveRuntime::new();
    let setup = runtime.submit(r#"let pkt = (IP("192.0.2.1","192.0.2.2") / UDP(1000,2000)).build(); const inspect_target = "pkt";"#);
    assert!(setup.success, "{}", setup.output);
    let packet = runtime.inspection_copy().unwrap();
    assert!(runtime.apply_inspection_copy(packet, true).is_err());
    assert_eq!(runtime.inspection_target(), "pkt");
    assert!(runtime.hex("selected_packet").is_err());
}

#[test]
fn dissection_does_not_change_packet() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(
        r#"
        let pkt = (
            IP("192.0.2.1","192.0.2.2")
            / UDP(1000,2000)
            / Raw("demo")
        ).build();
        "#,
    );

    assert!(result.success);

    let before = runtime.hex("pkt").unwrap();

    let diagram = runtime.dissection_snapshot().unwrap();

    assert!(diagram.svg().is_ok());

    assert_eq!(runtime.hex("pkt").unwrap(), before);
    assert!(!runtime.network_armed());
}

#[test]
fn png_export_preserves_existing_files_and_cleans_up_on_failure() {
    let mut runtime = InteractiveRuntime::new();
    assert!(
        runtime
            .submit(r#"let pkt = (IP("192.0.2.1","192.0.2.2") / UDP(1000,2000)).build();"#)
            .success
    );
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("preview.png");
    let command = format!("pkt.pngdump({path:?});");
    assert!(runtime.submit(&command).success);
    assert!(fs::read(&path).unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));
    fs::write(&path, b"preserve").unwrap();
    assert!(!runtime.submit(&command).success);
    assert_eq!(fs::read(&path).unwrap(), b"preserve");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}
