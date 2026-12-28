use rscapy_core::{
    error::{Error, Result},
    limits::ResourceLimits,
    metadata::{FieldKind, FieldMetadata, ProtocolMetadata},
    types::{DecodeMode, ProtocolId},
};

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_registry::protocol::{DecodedLayer, Protocol};

use super::ipv6_extensions::ExtensionKind;

pub fn id(kind: ExtensionKind) -> &'static str {
    match kind {
        ExtensionKind::HopByHop => "ipv6_hop",

        ExtensionKind::Routing => "ipv6_routing",

        ExtensionKind::Fragment => "ipv6_fragment",

        ExtensionKind::Destination => "ipv6_destination",
    }
}

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidField {
        field: "ipv6_extension".into(),
        reason: reason.into(),
    }
}

fn unsigned(fields: &Fields, name: &str, default: u8) -> Result<u8> {
    match fields.get(name) {
        None | Some(FieldValue::Auto) => Ok(default),

        Some(FieldValue::Unsigned(value)) => u8::try_from(*value).map_err(|_| invalid(name)),

        _ => Err(invalid(name)),
    }
}

pub struct ExtensionProtocol {
    kind: ExtensionKind,

    metadata: ProtocolMetadata,
}

impl ExtensionProtocol {
    pub fn new(kind: ExtensionKind) -> Result<Self> {
        let mut fields = vec![
            FieldMetadata {
                name: "next_header".into(),
                description: "Following protocol number".into(),
                kind: FieldKind::Unsigned,
                bit_width: Some(8),
                required: true,
            },
            FieldMetadata {
                name: "body".into(),
                description: "Extension header body".into(),
                kind: FieldKind::Bytes,
                bit_width: None,
                required: true,
            },
        ];

        if kind == ExtensionKind::Fragment {
            fields.push(FieldMetadata {
                name: "reserved".into(),
                description: "Reserved wire byte".into(),
                kind: FieldKind::Unsigned,
                bit_width: Some(8),
                required: false,
            });
        }

        Ok(Self {
            kind,

            metadata: ProtocolMetadata {
                id: ProtocolId::new(id(kind))?,

                name: kind.name().into(),

                description: "IPv6 extension header".into(),

                fields,

                references: vec!["RFC 8200".into()],
            },
        })
    }
}

impl Protocol for ExtensionProtocol {
    fn capabilities(&self) -> rscapy_registry::protocol::CodecCapabilities {
        rscapy_registry::protocol::CodecCapabilities::new(true, true)
    }

    fn field_span(
        &self,
        name: &str,
        fields: &Fields,
    ) -> Option<rscapy_registry::inspection::FieldSpan> {
        use rscapy_registry::inspection::FieldSpan;
        let (offset, width) = match (name, fields.get(name)?) {
            ("next_header", FieldValue::Unsigned(_)) => (0, 8),
            ("reserved", FieldValue::Unsigned(_)) if self.kind == ExtensionKind::Fragment => (8, 8),
            ("body", FieldValue::Bytes(bytes)) => (16, bytes.len().checked_mul(8)?),
            _ => return None,
        };
        FieldSpan::new(offset, width).ok()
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

        if data.len() < 8 {
            return Err(invalid("Truncated extension header"));
        }

        let length = if self.kind == ExtensionKind::Fragment {
            8
        } else {
            (usize::from(data[1]) + 1) * 8
        };

        let header = data
            .get(..length)
            .ok_or_else(|| invalid("Invalid extension length"))?;

        let mut fields = Fields::new();

        fields.insert(
            "next_header".into(),
            FieldValue::Unsigned(u128::from(header[0])),
        );

        fields.insert("body".into(), FieldValue::Bytes(header[2..].to_vec()));

        if self.kind == ExtensionKind::Fragment {
            fields.insert(
                "reserved".into(),
                FieldValue::Unsigned(u128::from(header[1])),
            );
        }

        limits.check_fields(fields.len())?;
        Ok(DecodedLayer {
            fields,

            consumed: length,

            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        let body = match fields.get("body") {
            Some(FieldValue::Bytes(value)) => value,

            _ => return Err(invalid("Extension body is required")),
        };

        let length = body.len().checked_add(2).ok_or(Error::ArithmeticOverflow)?;

        if !(8..=2048).contains(&length) || length % 8 != 0 {
            return Err(invalid("Extension body must be aligned"));
        }

        let second = if self.kind == ExtensionKind::Fragment {
            if length != 8 {
                return Err(invalid("Fragment header must be 8 bytes"));
            }

            unsigned(fields, "reserved", 0)?
        } else {
            u8::try_from(length / 8 - 1).map_err(|_| invalid("Invalid length"))?
        };

        let total = length
            .checked_add(payload.len())
            .ok_or(Error::ArithmeticOverflow)?;

        limits.check_packet_size(total)?;

        let mut output = Vec::with_capacity(total);

        output.push(unsigned(fields, "next_header", 59)?);

        output.push(second);

        output.extend_from_slice(body);

        output.extend_from_slice(payload);

        Ok(output)
    }
}
