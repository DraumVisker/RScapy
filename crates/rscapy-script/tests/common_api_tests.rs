use rhai::{Array, Blob, Engine, INT};

use rscapy_script::{api_inventory, common_api, native_packet};

fn engine() -> Engine {
    let mut engine = Engine::new();

    engine.set_max_operations(100_000);

    native_packet::register(&mut engine);
    common_api::register(&mut engine);

    engine
}

const BUILD: &str = r#"
    let pkt = ipv4_udp(
        "192.0.2.1",
        "192.0.2.2",
        49152,
        9000,
        blob(4, 1)
    );
"#;

fn script(code: &str) -> String {
    format!("{BUILD} {code}")
}

#[test]
fn standard_inventory() {
    let registry = api_inventory::registry().unwrap();

    assert!(registry.len() >= 70);
    assert!(registry.get("send").is_some());
    assert!(registry.get("show").is_some());
}

#[test]
fn list_protocols() {
    let output = engine().eval::<String>("ls()").unwrap();

    assert!(output.contains("ipv4"));
    assert!(output.contains("udp"));
    assert!(output.contains("dns"));
}

#[test]
fn list_callable_apis() {
    let output = engine().eval::<String>("lsc()").unwrap();

    assert!(output.contains("hexstr(packet)"));
    assert!(output.contains("send(packet)"));
}

#[test]
fn api_help() {
    let output = engine().eval::<String>(r#"help("send")"#).unwrap();

    assert!(output.contains("Status: implemented"));
    assert!(output.contains("Effect: network-transmit"));
    assert!(output.contains("one-shot permission"));
    assert!(output.contains("memory:true"));
}

#[test]
fn help_callable_api() {
    let output = engine().eval::<String>(r#"help("hexstr")"#).unwrap();

    assert!(output.contains("Status: implemented"));
}

#[test]
fn unknown_api_help_rejected() {
    assert!(engine().eval::<String>(r#"help("unknown_api")"#).is_err());
}

#[test]
fn bounded_sniff_api_status() {
    assert_eq!(
        engine().eval::<String>(r#"api_status("sniff")"#).unwrap(),
        "implemented",
    );
}

#[test]
fn implemented_api_status() {
    assert_eq!(
        engine().eval::<String>(r#"api_status("raw")"#).unwrap(),
        "implemented",
    );
}

#[test]
fn completion_returns_array() {
    let output = engine().eval::<Array>(r#"complete("hexstr")"#).unwrap();

    assert_eq!(output.len(), 1);
}

#[test]
fn partial_replay_included_in_completion() {
    let output = engine().eval::<Array>(r#"complete("send")"#).unwrap();

    let names: Vec<_> = output.iter().map(|value| value.to_string()).collect();
    assert!(names.iter().any(|name| name == "send"));

    assert!(names.iter().any(|name| name == "sendpfast"));
}

#[test]
fn packet_hexstr() {
    let output = engine().eval::<String>(&script("hexstr(pkt)")).unwrap();

    assert_eq!(output.len(), 64);
    assert!(output.starts_with("45"));
}

#[test]
fn raw_packet_bytes() {
    let output = engine().eval::<Blob>(&script("raw(pkt)")).unwrap();

    assert_eq!(output.len(), 32);
    assert_eq!(output[0], 0x45);
}

#[test]
fn independent_copy() {
    let output = engine()
        .eval::<INT>(&script(
            r#"
            let other = copy(pkt);
            other.set(0, "ttl", 10);
            pkt.get(0, "ttl")
            "#,
        ))
        .unwrap();

    assert_eq!(output, 64);
}

#[test]
fn packet_hexdiff() {
    let output = engine()
        .eval::<String>(&script(
            r#"
            let other = copy(pkt);
            other.replace(28, 1, blob(1, 170));
            hexdiff(pkt, other)
            "#,
        ))
        .unwrap();

    assert!(output.contains("Changed positions: 1"));
}

#[test]
fn packet_has_ipv4_layer() {
    assert!(
        engine()
            .eval::<bool>(&script(r#"haslayer(pkt, "ipv4")"#))
            .unwrap()
    );
}

#[test]
fn packet_has_udp_layer() {
    assert!(
        engine()
            .eval::<bool>(&script(r#"haslayer(pkt, "udp")"#))
            .unwrap()
    );
}

#[test]
fn packet_missing_tcp_layer() {
    assert!(
        !engine()
            .eval::<bool>(&script(r#"haslayer(pkt, "tcp")"#))
            .unwrap()
    );
}

#[test]
fn packet_layer_list() {
    let output = engine().eval::<Array>(&script("layers(pkt)")).unwrap();

    assert_eq!(output.len(), 2);
}

#[test]
fn api_counts_report() {
    let output = engine().eval::<String>("api_counts()").unwrap();

    assert!(output.contains("Implemented:"));
    assert!(output.contains("Partial:"));
    assert!(output.contains("Planned:"));
}

#[test]
fn full_api_inventory_report() {
    let output = engine().eval::<String>("api_inventory()").unwrap();

    assert!(output.contains("send | implemented"));
    assert!(output.contains("raw | implemented"));
}

#[test]
fn protocol_info_uses_registry_metadata() {
    let output = engine().eval::<String>(r#"protocol_info("ipv4")"#).unwrap();

    assert!(output.contains("ttl"));

    assert!(output.contains("bits: 8"));

    assert!(
        engine()
            .eval::<String>(r#"protocol_info("unknown_protocol")"#)
            .is_err()
    );
}
