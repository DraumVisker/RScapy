//! Offline extension using only the public SDK. The demo wire format is [kind, value].
use rscapy::prelude::*;

struct Sample(ProtocolMetadata);

impl Sample {
    fn new() -> Result<Self> {
        Ok(Self(ProtocolMetadata {
            id: ProtocolId::new("sample")?,
            name: "Sample".into(),
            description: "Two unsigned bytes".into(),
            references: Vec::new(),
            fields: ["kind", "value"]
                .into_iter()
                .map(|name| FieldMetadata {
                    name: name.into(),
                    description: format!("Sample {name}"),
                    kind: FieldKind::Unsigned,
                    bit_width: Some(8),
                    required: true,
                })
                .collect(),
        }))
    }
}

impl Protocol for Sample {
    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities::new(true, false)
    }

    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn decode(&self, data: &[u8], _: DecodeMode, limits: &ResourceLimits) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;
        let [kind, value] = data else {
            return Err(Error::InvalidLength {
                expected: 2,
                actual: data.len(),
            });
        };
        Ok(DecodedLayer {
            fields: Fields::from([
                ("kind".into(), FieldValue::Unsigned((*kind).into())),
                ("value".into(), FieldValue::Unsigned((*value).into())),
            ]),
            consumed: 2,
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        limits.check_packet_size(2)?;
        if !payload.is_empty() {
            return Err(Error::InvalidLength {
                expected: 0,
                actual: payload.len(),
            });
        }
        ["kind", "value"]
            .into_iter()
            .map(|name| {
                if let Some(FieldValue::Unsigned(n)) = fields.get(name)
                    && let Ok(byte) = u8::try_from(*n)
                {
                    return Ok(byte);
                }
                Err(Error::InvalidField {
                    field: name.into(),
                    reason: "Expected one unsigned byte".into(),
                })
            })
            .collect()
    }
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut catalog = Catalog::standard()?;
    let codec = Sample::new()?;
    assert_eq!(codec.contract_version(), PROTOCOL_CONTRACT_VERSION);
    codec.metadata().validate()?;
    catalog.install(ProtocolExtension::new(codec).alias("demo").link_type(147))?;
    let info = catalog.protocol_info("demo")?;
    assert_eq!(info.capabilities.encoding, Some(true));
    assert_eq!(info.link_types, [147]);
    let packet = catalog.try_decode("sample", &[1, 42])?;
    assert_eq!(packet.getfieldval("value"), Some(FieldValue::Unsigned(42)));
    assert_eq!(
        catalog.try_encode(&packet, WirePolicy::default())?.bytes(),
        &[1, 42]
    );
    assert!(catalog.decode("sample", &[1]).is_err());
    assert!(catalog.register(Sample::new()?).is_err());
    assert!(Catalog::standard()?.protocol_metadata("sample").is_err());
    let profile = catalog.export_profile()?;
    let mut restored = Catalog::standard()?;
    restored.try_register(Sample::new()?)?;
    restored.apply_profile(&profile)?;
    assert_eq!(restored.capture_protocol(147, &[1, 42])?, "sample");
    let framework = Framework::new(catalog)?;
    framework.run(|| -> std::result::Result<(), String> {
        let decoded = Packet::from_bytes("demo", &[1, 42])?;
        assert!(decoded.haslayer("sample"));
        assert!(decoded.show2()?.contains("value"));
        let mut bench = rscapy::packet::standard::interactive::Workbench::default();
        bench.load("demo", vec![1, 42])?;
        assert!(bench.inspect()?.contains("value"));
        Ok(())
    })?;
    let worker = framework.spawn_worker(|_| {
        let packet = Packet::from_bytes("demo", &[1, 42])?;
        Ok(packet.getfieldval("value"))
    })?;
    assert_eq!(worker.wait()?, Some(FieldValue::Unsigned(42)));
    assert!(Packet::from_bytes("demo", &[1, 42]).is_err());
    #[cfg(feature = "scripting")]
    {
        let mut engine = rscapy::script::evaluator::ScriptEngine::with_framework(framework);
        let result = engine.eval(r#"let p = packet_hex("demo", "012a"); ls().contains("sample") && protocol_info("demo").contains("Encoding: yes") && help("demo").contains("value") && p.getfieldval("value") == 42"#)?;
        assert_eq!(result.as_bool(), Ok(true));
    }
    println!("sample: round trip OK, value=42");
    Ok(())
}
