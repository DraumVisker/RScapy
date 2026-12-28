use rscapy_core::{
    error::{Error, Result},
    limits::ResourceLimits,
    metadata::{FieldKind, FieldMetadata, ProtocolMetadata},
    types::{DecodeMode, ProtocolId},
};

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_registry::{
    inspection::FieldSpan,
    protocol::{DecodedLayer, Protocol},
};

use super::dns;

pub struct DnsProtocol {
    metadata: ProtocolMetadata,
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidField {
        field: "dns".into(),
        reason: reason.into(),
    }
}

impl DnsProtocol {
    pub fn new() -> Result<Self> {
        let definitions = [
            ("id", "Transaction identifier"),
            ("flags", "DNS message flags"),
            ("qdcount", "Question count"),
            ("ancount", "Answer count"),
            ("nscount", "Authority record count"),
            ("arcount", "Additional record count"),
        ];

        let fields = definitions
            .into_iter()
            .map(|(name, description)| FieldMetadata {
                name: name.into(),
                description: description.into(),
                kind: FieldKind::Unsigned,
                bit_width: Some(16),
                required: true,
            })
            .collect();

        Ok(Self {
            metadata: ProtocolMetadata {
                id: ProtocolId::new("dns")?,
                name: "Domain Name System".into(),
                description: "DNS queries and resource records".into(),
                fields,
                references: Vec::new(),
            },
        })
    }
}

impl Protocol for DnsProtocol {
    fn capabilities(&self) -> rscapy_registry::protocol::CodecCapabilities {
        rscapy_registry::protocol::CodecCapabilities::new(true, true)
    }

    fn metadata(&self) -> &ProtocolMetadata {
        &self.metadata
    }

    fn decode(
        &self,
        data: &[u8],
        _mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;

        let message = dns::parse(data).map_err(invalid)?;

        let mut fields = Fields::new();

        for (index, name) in ["id", "flags", "qdcount", "ancount", "nscount", "arcount"]
            .into_iter()
            .enumerate()
        {
            let start = index * 2;

            let value = u16::from_be_bytes([data[start], data[start + 1]]);

            fields.insert(name.into(), FieldValue::Unsigned(u128::from(value)));
        }

        let questions = message
            .questions
            .iter()
            .map(|question| {
                let mut values = Fields::new();

                values.insert("name".into(), FieldValue::Text(question.name.clone()));

                values.insert(
                    "type".into(),
                    FieldValue::Unsigned(u128::from(question.qtype)),
                );

                values.insert(
                    "class".into(),
                    FieldValue::Unsigned(u128::from(question.class)),
                );

                FieldValue::Structure(values)
            })
            .collect();

        fields.insert("questions".into(), FieldValue::Sequence(questions));

        fields.insert("_header".into(), FieldValue::Bytes(data.to_vec()));

        limits.check_fields(fields.len())?;
        Ok(DecodedLayer {
            fields,
            consumed: data.len(),
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        if !payload.is_empty() {
            return Err(invalid("DNS cannot contain an untyped child payload"));
        }

        let mut output = match fields.get("_header") {
            Some(FieldValue::Bytes(bytes)) => bytes.clone(),

            _ => {
                return Err(invalid("DNS requires a message template"));
            }
        };

        if output.len() < 12 {
            return Err(invalid("Truncated DNS template"));
        }

        for (index, name) in ["id", "flags", "qdcount", "ancount", "nscount", "arcount"]
            .into_iter()
            .enumerate()
        {
            match fields.get(name) {
                Some(FieldValue::Unsigned(value)) => {
                    let value =
                        u16::try_from(*value).map_err(|_| invalid("DNS field exceeds 16 bits"))?;

                    let start = index * 2;

                    output[start..start + 2].copy_from_slice(&value.to_be_bytes());
                }

                None | Some(FieldValue::Auto) => {}

                _ => return Err(invalid("Invalid DNS field value")),
            }
        }

        limits.check_packet_size(output.len())?;

        Ok(output)
    }

    fn field_span(&self, name: &str, _fields: &Fields) -> Option<FieldSpan> {
        let index = match name {
            "id" => 0,
            "flags" => 1,
            "qdcount" => 2,
            "ancount" => 3,
            "nscount" => 4,
            "arcount" => 5,
            _ => return None,
        };

        FieldSpan::new(index * 16, 16).ok()
    }

    fn explain_layer(&self, fields: &Fields) -> Option<String> {
        let response = matches!(
            fields.get("flags"),
            Some(FieldValue::Unsigned(flags))
                if flags & 0x8000 != 0
        );

        Some(
            if response {
                "DNS response"
            } else {
                "DNS query"
            }
            .into(),
        )
    }
}
