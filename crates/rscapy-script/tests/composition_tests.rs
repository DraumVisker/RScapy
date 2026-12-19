use rhai::{Dynamic, Engine, INT};

use rscapy_script::{common_api, composition_api, native_packet, packet_list};

fn engine() -> Engine {
    let mut engine = Engine::new();

    engine.set_max_operations(100_000);

    native_packet::register(&mut engine);
    common_api::register(&mut engine);
    composition_api::register(&mut engine);
    packet_list::register(&mut engine);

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
fn ipv4_udp_composition() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let p = (IP("192.0.2.1","192.0.2.2") / UDP(49152,9000) / Raw("test")).build(); p.length"#)
        ).unwrap();
    assert_eq!(result, 32);
}

#[test]
fn ipv6_udp_composition() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let p = (IPv6("2001:db8::1","2001:db8::2") / UDP(49152,9000) / Raw("test")).build(); p.length"#)
        ).unwrap();
    assert_eq!(result, 52);
}

#[test]
fn ipv4_tcp_composition() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let p = (IP("192.0.2.1","192.0.2.2") / TCP(49152,80)).build(); p.length"#,
        ))
        .unwrap();
    assert_eq!(result, 40);
}

#[test]
fn ipv6_tcp_composition() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let p = (IPv6("2001:db8::1","2001:db8::2") / TCP(49152,80)).build(); p.length"#,
        ))
        .unwrap();
    assert_eq!(result, 60);
}

#[test]
fn ethernet_ipv4_udp() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let p = (Ether("02:00:00:00:00:01","02:00:00:00:00:02") / IP("192.0.2.1","192.0.2.2") / UDP(49152,9000) / Raw("test")).build(); p.length"#)
        ).unwrap();
    assert_eq!(result, 46);
}

#[test]
fn ethernet_ipv6_udp() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let p = (Ether("02:00:00:00:00:01","02:00:00:00:00:02") / IPv6("2001:db8::1","2001:db8::2") / UDP(49152,9000) / Raw("test")).build(); p.length"#)
        ).unwrap();
    assert_eq!(result, 66);
}

#[test]
fn empty_udp_payload() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let p = (IP("192.0.2.1","192.0.2.2") / UDP(1,2)).build(); p.length"#,
        ))
        .unwrap();
    assert_eq!(result, 28);
}

#[test]
fn blob_payload() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let p = (IP("192.0.2.1","192.0.2.2") / UDP(1,2) / Raw(blob(4,170))).build(); p.length"#)
        ).unwrap();
    assert_eq!(result, 32);
}

#[test]
fn stack_layer_count() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let s = IP("192.0.2.1","192.0.2.2") / UDP(1,2) / Raw("x"); s.layer_count"#,
        ))
        .unwrap();
    assert_eq!(result, 3);
}

#[test]
fn composition_is_independent() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let s = IP("192.0.2.1","192.0.2.2"); let t = s / UDP(1,2); s.layer_count"#,
        ))
        .unwrap();
    assert_eq!(result, 1);
}

#[test]
fn packet_list_empty() {
    let result = engine()
        .eval::<INT>(&script(r#"let items = PacketList(); items.length"#))
        .unwrap();
    assert_eq!(result, 0);
}

#[test]
fn packet_list_push() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let items = PacketList(); items.push(pkt); items.length"#,
        ))
        .unwrap();
    assert_eq!(result, 1);
}

#[test]
fn packet_list_get() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let items = PacketList(); items.push(pkt); let p = items.get(0); p.length"#,
        ))
        .unwrap();
    assert_eq!(result, 32);
}

#[test]
fn packet_list_index() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let items = PacketList(); items.push(pkt); let p = items[0]; p.length"#,
        ))
        .unwrap();
    assert_eq!(result, 32);
}

#[test]
fn packet_list_remove() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let items = PacketList(); items.push(pkt); let p = items.remove(0); items.length"#,
        ))
        .unwrap();
    assert_eq!(result, 0);
}

#[test]
fn packet_list_clear() {
    let result = engine()
        .eval::<INT>(&script(
            r#"let items = PacketList(); items.push(pkt); items.clear(); items.length"#,
        ))
        .unwrap();
    assert_eq!(result, 0);
}

#[test]
fn packet_list_snapshot() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let items = PacketList(); items.push(pkt); pkt.set(0,"ttl",10); let saved = items.get(0); saved.get(0,"ttl")"#)
        ).unwrap();
    assert_eq!(result, 64);
}

#[test]
fn packet_list_copy_independence() {
    let result = engine()
        .eval::<INT>(
            &script(r#"let items = PacketList(); items.push(pkt); let p = items.get(0); p.set(0,"ttl",10); let saved = items.get(0); saved.get(0,"ttl")"#)
        ).unwrap();
    assert_eq!(result, 64);
}

#[test]
fn invalid_ipv4_address() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"IP("invalid","192.0.2.2")"#))
            .is_err()
    );
}

#[test]
fn invalid_ipv6_address() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"IPv6("invalid","2001:db8::2")"#))
            .is_err()
    );
}

#[test]
fn invalid_mac() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"Ether("invalid","02:00:00:00:00:02")"#))
            .is_err()
    );
}

#[test]
fn negative_port() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"UDP(-1,9000)"#))
            .is_err()
    );
}

#[test]
fn overflowing_port() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"TCP(65536,80)"#))
            .is_err()
    );
}

#[test]
fn duplicate_ip_layer() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(
                r#"IP("192.0.2.1","192.0.2.2") / IP("192.0.2.3","192.0.2.4")"#
            ))
            .is_err()
    );
}

#[test]
fn duplicate_transport() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"UDP(1,2) / TCP(1,2)"#))
            .is_err()
    );
}

#[test]
fn invalid_layer_order() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"UDP(1,2) / IP("192.0.2.1","192.0.2.2")"#))
            .is_err()
    );
}

#[test]
fn missing_transport() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"let s = IP("192.0.2.1","192.0.2.2"); s.build()"#))
            .is_err()
    );
}

#[test]
fn missing_network() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"let s = UDP(1,2); s.build()"#))
            .is_err()
    );
}

#[test]
fn oversized_payload() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"Raw(blob(65508,1))"#))
            .is_err()
    );
}

#[test]
fn list_out_of_bounds() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"let items = PacketList(); items.get(0)"#))
            .is_err()
    );
}

#[test]
fn list_negative_index() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"let items = PacketList(); items.get(-1)"#))
            .is_err()
    );
}

#[test]
fn list_invalid_remove() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(r#"let items = PacketList(); items.remove(0)"#))
            .is_err()
    );
}

#[test]
fn list_capacity() {
    assert!(
        engine()
            .eval::<Dynamic>(&script(
                r#"let items = PacketList(); for n in 0..33 { items.push(pkt); }"#
            ))
            .is_err()
    );
}

#[test]
fn composed_udp_checksum_valid() {
    let result = engine()
        .eval::<String>(
            r#"
            let s = IP(
                "192.0.2.1",
                "192.0.2.2"
            ) / UDP(49152,9000) / Raw("test");

            s.show()
            "#,
        )
        .unwrap();

    assert!(result.contains("TRANSPORT_CHECKSUM_VALID"));
}

#[test]
fn composed_ipv6_checksum_valid() {
    let result = engine()
        .eval::<String>(
            r#"
            let s = IPv6(
                "2001:db8::1",
                "2001:db8::2"
            ) / UDP(49152,9000) / Raw("test");

            s.show()
            "#,
        )
        .unwrap();

    assert!(result.contains("TRANSPORT_CHECKSUM_VALID"));
}

#[test]
fn composed_wire_roundtrip() {
    let result = engine()
        .eval::<String>(
            r#"
            let s = IP(
                "192.0.2.1",
                "192.0.2.2"
            ) / UDP(49152,9000) / Raw("test");

            let p = s.build();

            let copy = packet_hex(
                "ipv4",
                p.to_hex()
            );

            copy.to_hex()
            "#,
        )
        .unwrap();

    assert_eq!(result.len(), 64);
}

#[test]
fn list_summary() {
    let result = engine()
        .eval::<String>(&script(
            r#"
                let items = PacketList();
                items.push(pkt);
                items.summary()
                "#,
        ))
        .unwrap();

    assert!(result.contains("PacketList: 1 packets"));
}
