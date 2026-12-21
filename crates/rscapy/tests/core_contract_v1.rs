//! Contract checks using only the feature-independent SDK prelude.
use rscapy::prelude::*;

struct Marker(ProtocolMetadata);
impl Marker {
    fn new() -> Self {
        Self(ProtocolMetadata {
            id: ProtocolId::new("marker").unwrap(),
            name: "Context marker".into(),
            description: String::new(),
            references: vec![],
            fields: vec![FieldMetadata {
                name: "value".into(),
                description: String::new(),
                kind: FieldKind::Unsigned,
                bit_width: Some(8),
                required: true,
            }],
        })
    }
}
impl Protocol for Marker {
    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }
    fn decode(&self, _: &[u8], _: DecodeMode, _: &ResourceLimits) -> Result<DecodedLayer> {
        Err(Error::UnsupportedOperation {
            operation: "Requires UDP parent".into(),
        })
    }
    fn decode_with_context(&self, data: &[u8], ctx: &DecodeContext<'_>) -> Result<DecodedLayer> {
        assert_eq!(ctx.offset, 56);
        assert_eq!(
            ctx.parents
                .iter()
                .map(|p| p.protocol.as_str())
                .collect::<Vec<_>>(),
            ["ipv6", "ipv6_hop", "udp"]
        );
        assert_eq!(
            ctx.parent_field(&ProtocolId::new("udp")?, "dport"),
            Some(&FieldValue::Unsigned(9000))
        );
        match data {
            [42] => Ok(DecodedLayer {
                consumed: 1,
                next: None,
                fields: Fields::from([("value".into(), FieldValue::Unsigned(42))]),
            }),
            [0] => Err(Error::ArithmeticOverflow),
            [1] => Err(Error::ResourceLimitExceeded {
                resource: "marker".into(),
                limit: 1,
                actual: 2,
            }),
            _ => Err(Error::MalformedPacket {
                offset: ctx.offset,
                reason: "Unknown marker".into(),
            }),
        }
    }
    fn encode(&self, _: &Fields, _: &[u8], _: &ResourceLimits) -> Result<Vec<u8>> {
        Err(Error::UnsupportedOperation {
            operation: "decode only".into(),
        })
    }
}
fn frame(value: u8) -> Vec<u8> {
    let mut bytes = vec![0; 40];
    bytes[0] = 0x60;
    bytes[5] = 17;
    bytes[7] = 64;
    bytes.extend([17, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x23, 0x28, 0, 9, 0, 0, value]);
    bytes
}
fn catalog() -> Catalog {
    let mut catalog = Catalog::standard().unwrap();
    catalog.try_register(Marker::new()).unwrap();
    catalog
        .bind_udp(UdpBinding {
            protocol: ProtocolId::new("marker").unwrap(),
            source: None,
            destination: Some(9000),
        })
        .unwrap();
    catalog
}
#[test]
fn extension_boundary_is_feature_independent() {
    assert_eq!(PROTOCOL_CONTRACT_VERSION, 1);
    let mut c = catalog();
    assert!(matches!(
        c.try_register(Marker::new()),
        Err(Error::InvalidConfiguration { .. })
    ));
    let framework = Framework::new(c).unwrap();
    let packet = framework.catalog().try_decode("ipv6", &frame(42)).unwrap();
    assert_eq!(packet.layers[3].offset, 56);
    assert_eq!(packet.layers[3].protocol.as_str(), "marker");
    assert_eq!(packet.getfieldval("value"), Some(FieldValue::Unsigned(42)));
    assert!(packet.payload.is_empty());
    assert!(matches!(
        framework
            .catalog()
            .try_encode(&packet, WirePolicy::default()),
        Err(Error::UnsupportedOperation { .. })
    ));
    assert_eq!(
        Catalog::standard()
            .unwrap()
            .try_decode("ipv6", &frame(42))
            .unwrap()
            .payload,
        [42]
    );
}
#[test]
fn generic_binding_continues_with_absolute_parent_context() {
    let mut c = Catalog::standard().unwrap();
    c.try_register(Marker::new()).unwrap();
    c.bind_layer("udp", "dport", 9000, "marker").unwrap();
    let p = c.try_decode("ipv6", &frame(42)).unwrap();
    assert_eq!(p.layers[3].offset, 56);
    assert_eq!(p.layers[3].protocol.as_str(), "marker");
}
#[test]
fn udp_probe_preserves_unknown_input_but_not_system_failures() {
    let c = catalog();
    let packet = c.try_decode("ipv6", &frame(99)).unwrap();
    assert_eq!(packet.payload, [99]);
    assert_eq!(packet.layers.len(), 3);
    assert!(matches!(
        c.try_decode("ipv6", &frame(0)),
        Err(Error::ArithmeticOverflow)
    ));
    assert!(
        matches!(c.try_decode("ipv6",&frame(1)),Err(Error::ResourceLimitExceeded{resource,limit:1,actual:2}) if resource=="marker")
    );
}
#[test]
fn layer_budget_covers_extensions_and_application_before_dispatch() {
    let mut c = catalog();
    for limit in 1..4 {
        c.limits.max_layers = limit;
        assert!(
            matches!(c.try_decode("ipv6",&frame(0)),Err(Error::ResourceLimitExceeded{resource,limit:n,actual}) if resource=="layers" && n==limit && actual==limit+1)
        );
    }
    c.limits.max_layers = 4;
    assert!(c.try_decode("ipv6", &frame(42)).is_ok());
}
#[test]
fn typed_errors_and_string_adapters_coexist() {
    let mut c = catalog();
    assert!(matches!(
        c.try_decode("missing", &[]),
        Err(Error::UnknownProtocol { .. })
    ));
    assert!(matches!(
        c.try_decode("ipv4", &[0]),
        Err(Error::MalformedPacket { offset: 0, .. })
    ));
    assert!(
        c.decode("ipv4", &[0])
            .unwrap_err()
            .contains("Truncated IPv4 header")
    );
    c.limits.max_fields = 0;
    assert!(matches!(
        c.try_decode("ipv6", &frame(42)),
        Err(Error::InvalidConfiguration { .. })
    ));
    assert!(matches!(
        c.try_encode(&Packet::default(), WirePolicy::raw()),
        Err(Error::InvalidConfiguration { .. })
    ));
}

#[test]
fn legacy_capabilities_are_undeclared() {
    assert_eq!(Marker::new().capabilities().encoding, None);
    assert_eq!(Marker::new().capabilities().field_spans, None);
}
