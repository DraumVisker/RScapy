use std::borrow::Cow;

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

// RFC 1035 §4.1.1: six consecutive 16-bit words in wire order.
const HEADER_FIELDS: [(&str, &str); 6] = [
    ("id", "Transaction identifier"),
    ("flags", "DNS message flags"),
    ("qdcount", "Question count"),
    ("ancount", "Answer count"),
    ("nscount", "Authority record count"),
    ("arcount", "Additional record count"),
];

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidField {
        field: "dns".into(),
        reason: reason.into(),
    }
}

fn template(fields: &Fields) -> Result<&[u8]> {
    let Some(FieldValue::Bytes(bytes)) = fields.get("_header") else {
        return Err(invalid("DNS requires a message template"));
    };
    if bytes.len() < 12 {
        return Err(invalid("Truncated DNS template"));
    }
    Ok(bytes)
}

fn patched_message<'a>(template: &'a [u8], fields: &Fields) -> Result<Cow<'a, [u8]>> {
    let mut output = Cow::Borrowed(template);
    for (index, (name, _)) in HEADER_FIELDS.into_iter().enumerate() {
        let value = match fields.get(name) {
            Some(FieldValue::Unsigned(value)) => u16::try_from(*value)
                .map_err(|_| invalid("DNS field exceeds 16 bits"))?
                .to_be_bytes(),
            None | Some(FieldValue::Auto) => continue,
            _ => return Err(invalid("Invalid DNS field value")),
        };
        let start = index * 2;
        if template[start..start + 2] != value {
            output.to_mut()[start..start + 2].copy_from_slice(&value);
        }
    }
    Ok(output)
}

impl DnsProtocol {
    pub fn new() -> Result<Self> {
        let fields = HEADER_FIELDS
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
        // Bound all four declared sections before the parser allocates any
        // questions or records. Its independent 1,024-item cap still applies.
        if let Some(counts) = data.get(4..12) {
            let (sections, _) = counts.as_chunks::<2>();
            let items = sections
                .iter()
                .map(|&pair| usize::from(u16::from_be_bytes(pair)))
                .sum();
            limits.check_collection_items(items)?;
        }

        let message = dns::parse(data).map_err(invalid)?;

        let mut fields = Fields::new();

        for (index, (name, _)) in HEADER_FIELDS.into_iter().enumerate() {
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

    fn validate_fields(&self, fields: &Fields) -> Result<()> {
        // The pipeline invokes this hook for strict validation, independently of wire mode.
        let template = template(fields)?;
        if template.len() > usize::from(u16::MAX) {
            return Err(invalid("Invalid DNS message size"));
        }
        let output = patched_message(template, fields)?;
        // All three record sections share a layout. Parsing alone would allow an
        // edit to silently move records between sections without changing their sum.
        if output[4..12] != template[4..12] {
            return Err(invalid(
                "DNS section counts do not match the message template",
            ));
        }
        dns::parse(&output).map_err(invalid)?;
        Ok(())
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        if !payload.is_empty() {
            return Err(invalid("DNS cannot contain an untyped child payload"));
        }

        let template = template(fields)?;
        limits.check_packet_size(template.len())?;
        Ok(patched_message(template, fields)?.into_owned())
    }

    fn field_span(&self, name: &str, _fields: &Fields) -> Option<FieldSpan> {
        let index = HEADER_FIELDS.iter().position(|(field, _)| *field == name)?;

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
