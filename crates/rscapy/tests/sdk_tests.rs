use rscapy::prelude::*;

#[test]
fn offline_sdk_build_and_decode() {
    let ip = LayerStack::new(LayerSpec::Ipv4 {
        source: "192.0.2.1".parse().unwrap(),
        destination: "192.0.2.2".parse().unwrap(),
    })
    .unwrap();

    let udp = LayerStack::new(LayerSpec::Udp {
        source: 49152,
        destination: 9000,
    })
    .unwrap();

    let raw = LayerStack::new(LayerSpec::Raw(b"SDK".to_vec())).unwrap();

    let built = ip
        .compose(&udp)
        .unwrap()
        .compose(&raw)
        .unwrap()
        .build()
        .unwrap();

    let decoded = Catalog::standard()
        .unwrap()
        .decode(&built.protocol, &built.bytes)
        .unwrap();

    assert_eq!(decoded.payload, b"SDK");

    assert_eq!(decoded.layers.len(), 2);
}

struct ExampleTag(ProtocolMetadata);

impl Protocol for ExampleTag {
    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn decode(
        &self,
        data: &[u8],
        _mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;

        let tag = *data.first().ok_or(Error::UnexpectedEof {
            offset: 0,
            expected: 1,
            remaining: 0,
        })?;

        let mut fields = Fields::new();

        fields.insert("tag".into(), FieldValue::Unsigned(u128::from(tag)));

        Ok(DecodedLayer {
            fields,
            consumed: 1,
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        let invalid = || Error::InvalidField {
            field: "tag".into(),
            reason: "Expected byte".into(),
        };

        let Some(FieldValue::Unsigned(tag)) = fields.get("tag") else {
            return Err(invalid());
        };

        let tag = u8::try_from(*tag).map_err(|_| invalid())?;

        limits.check_packet_size(
            payload
                .len()
                .checked_add(1)
                .ok_or(Error::ArithmeticOverflow)?,
        )?;

        let mut bytes = vec![tag];

        bytes.extend_from_slice(payload);

        Ok(bytes)
    }
}

#[test]
fn external_protocol_registration_roundtrip() {
    let metadata = ProtocolMetadata {
        id: ProtocolId::new("example_tag").unwrap(),
        name: "Example Tag".into(),
        description: "Test extension".into(),

        fields: vec![FieldMetadata {
            name: "tag".into(),
            description: "Tag byte".into(),
            kind: FieldKind::Unsigned,
            bit_width: Some(8),
            required: true,
        }],

        references: Vec::new(),
    };

    let mut catalog = Catalog::standard().unwrap();

    catalog.register(ExampleTag(metadata)).unwrap();

    assert_eq!(
        catalog
            .protocol_metadata("example_tag")
            .unwrap()
            .fields
            .len(),
        1,
    );

    let mut packet = catalog.decode("example_tag", &[7, 8, 9]).unwrap();

    catalog
        .set_field(&mut packet, 0, "tag", FieldValue::Unsigned(42))
        .unwrap();

    assert_eq!(
        catalog
            .encode(&packet, WirePolicy::default(),)
            .unwrap()
            .bytes(),
        &[42, 8, 9],
    );
}
