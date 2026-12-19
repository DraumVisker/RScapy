use rscapy_core::types::ProtocolId;

use rscapy_packet::standard::{
    advanced_builder::{self, ChecksumMode, Ipv4Config, Network, TcpConfig},
    catalog::Catalog,
    construction,
    tcp_binding::{TcpBinding, TcpBindings},
};

fn tcp_packet(payload: &[u8]) -> Vec<u8> {
    let source = "192.0.2.1".parse().unwrap();

    let destination = "192.0.2.2".parse().unwrap();

    let segment = advanced_builder::tcp(
        Network::Ipv4 {
            source,
            destination,
        },
        TcpConfig {
            source_port: 49152,
            destination_port: 9000,
            flags: 0x18,
            ..TcpConfig::default()
        },
        &[],
        payload,
    )
    .unwrap();

    advanced_builder::ipv4(
        Ipv4Config {
            source,
            destination,
            protocol: 6,
            ttl: 64,
            identification: 0,
            flags_fragment: 0,
            checksum: ChecksumMode::Automatic,
        },
        &[],
        &segment,
    )
    .unwrap()
}

#[test]
fn tcp_binding_requires_known_protocol() {
    let catalog = Catalog::standard().unwrap();

    let mut bindings = TcpBindings::default();

    assert!(
        bindings
            .bind(
                &catalog,
                TcpBinding {
                    protocol: ProtocolId::new("unknown").unwrap(),
                    source: None,
                    destination: Some(9000),
                },
            )
            .is_err()
    );
}

#[test]
fn tcp_binding_requires_port() {
    let catalog = Catalog::standard().unwrap();

    let mut bindings = TcpBindings::default();

    assert!(
        bindings
            .bind(
                &catalog,
                TcpBinding {
                    protocol: ProtocolId::new("dns").unwrap(),
                    source: None,
                    destination: None,
                },
            )
            .is_err()
    );
}

#[test]
fn explicit_complete_message_binding() {
    let catalog = Catalog::standard().unwrap();

    let mut bindings = TcpBindings::default();

    bindings
        .bind(
            &catalog,
            TcpBinding {
                protocol: ProtocolId::new("dns").unwrap(),
                source: None,
                destination: Some(9000),
            },
        )
        .unwrap();

    let message = construction::dns_query("example.com", 1).unwrap();

    let bytes = tcp_packet(&message);

    let mut packet = catalog.decode("ipv4", &bytes).unwrap();

    assert!(
        bindings
            .promote_complete_segment(&catalog, &mut packet, 49152, 9000,)
            .unwrap()
    );

    assert_eq!(packet.layers.last().unwrap().protocol.as_str(), "dns",);

    assert!(packet.payload.is_empty());
}

#[test]
fn tcp_binding_does_not_accept_truncation() {
    let catalog = Catalog::standard().unwrap();

    let mut bindings = TcpBindings::default();

    bindings
        .bind(
            &catalog,
            TcpBinding {
                protocol: ProtocolId::new("dns").unwrap(),
                source: None,
                destination: Some(9000),
            },
        )
        .unwrap();

    let bytes = tcp_packet(&[1, 2, 3]);

    let mut packet = catalog.decode("ipv4", &bytes).unwrap();

    assert!(
        !bindings
            .promote_complete_segment(&catalog, &mut packet, 49152, 9000,)
            .unwrap()
    );

    assert_eq!(packet.payload, vec![1, 2, 3],);
}
