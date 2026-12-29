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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bootp,
    Dhcp,
    Dhcpv6,
}

const COOKIE: [u8; 4] = [99, 130, 83, 99];

fn invalid(reason: impl Into<String>) -> Error {
    Error::InvalidField {
        field: "dhcp".into(),
        reason: reason.into(),
    }
}

fn number(fields: &mut Fields, name: &str, value: u128) {
    fields.insert(name.into(), FieldValue::Unsigned(value));
}

fn bytes(fields: &mut Fields, name: &str, value: &[u8]) {
    fields.insert(name.into(), FieldValue::Bytes(value.to_vec()));
}

fn option(code: u16, data: &[u8]) -> FieldValue {
    let mut fields = Fields::new();

    number(&mut fields, "code", u128::from(code));

    bytes(&mut fields, "data", data);

    FieldValue::Structure(fields)
}

pub fn parse(kind: Kind, data: &[u8]) -> Result<Fields> {
    parse_with_message_offset(kind, data).map(|(fields, _)| fields)
}

/// Return the validated DHCPv4 option 53 value offset for in-place template edits.
pub(super) fn parse_with_message_offset(
    kind: Kind,
    data: &[u8],
) -> Result<(Fields, Option<usize>)> {
    if data.len() > 65535 {
        return Err(invalid("Message too large"));
    }

    let mut fields = Fields::new();
    let mut options = Vec::new();
    let mut message_offset = None;

    if kind == Kind::Dhcpv6 {
        if data.len() < 4 || !(1..=11).contains(&data[0]) {
            return Err(invalid("Unsupported or truncated DHCPv6 message"));
        }

        number(&mut fields, "message_type", u128::from(data[0]));

        number(
            &mut fields,
            "xid",
            u128::from(u32::from_be_bytes([0, data[1], data[2], data[3]])),
        );

        let mut pos = 4;

        while pos < data.len() {
            if options.len() >= 256 {
                return Err(invalid("Too many DHCPv6 options"));
            }

            let header = data
                .get(pos..pos + 4)
                .ok_or_else(|| invalid("Truncated DHCPv6 option"))?;

            let code = u16::from_be_bytes([header[0], header[1]]);

            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));

            pos += 4;

            let value = data
                .get(pos..pos + length)
                .ok_or_else(|| invalid("Truncated DHCPv6 value"))?;

            options.push(option(code, value));

            pos += length;
        }
    } else {
        if data.len() < 236 || !matches!(data[0], 1 | 2) || data[2] > 16 {
            return Err(invalid("Invalid BOOTP header"));
        }

        for (index, name) in ["op", "htype", "hlen", "hops"].into_iter().enumerate() {
            number(&mut fields, name, u128::from(data[index]));
        }

        number(
            &mut fields,
            "xid",
            u128::from(u32::from_be_bytes([data[4], data[5], data[6], data[7]])),
        );

        number(
            &mut fields,
            "flags",
            u128::from(u16::from_be_bytes([data[10], data[11]])),
        );

        for (index, name) in ["ciaddr", "yiaddr", "siaddr", "giaddr"]
            .into_iter()
            .enumerate()
        {
            bytes(&mut fields, name, &data[12 + index * 4..16 + index * 4]);
        }

        bytes(&mut fields, "chaddr", &data[28..28 + usize::from(data[2])]);

        if kind == Kind::Bootp {
            if data.get(236..240) == Some(COOKIE.as_slice()) {
                return Err(invalid("DHCP cookie present"));
            }

            bytes(&mut fields, "vendor", &data[236..]);

            return Ok((fields, None));
        }

        if data.get(236..240) != Some(COOKIE.as_slice()) {
            return Err(invalid("Missing DHCP cookie"));
        }

        let mut pos = 240;
        let mut ended = false;
        let mut message = None;

        while pos < data.len() {
            let code = data[pos];

            pos += 1;

            if code == 0 {
                continue;
            }

            if code == 255 {
                ended = true;
                break;
            }

            if options.len() >= 256 {
                return Err(invalid("Too many DHCP options"));
            }

            let length = usize::from(
                *data
                    .get(pos)
                    .ok_or_else(|| invalid("Missing DHCP option length"))?,
            );

            pos += 1;

            let value = data
                .get(pos..pos + length)
                .ok_or_else(|| invalid("Truncated DHCP option"))?;

            if code == 53 {
                if value.len() != 1 || message.is_some() || value[0] == 0 {
                    return Err(invalid("Invalid DHCP message type"));
                }

                message = Some(value[0]);
                message_offset = Some(pos);
            }

            options.push(option(u16::from(code), value));

            pos += length;
        }

        if !ended {
            return Err(invalid("Missing DHCP end option"));
        }

        number(
            &mut fields,
            "message_type",
            u128::from(message.ok_or_else(|| invalid("Missing DHCP message type"))?),
        );
    }

    fields.insert("options".into(), FieldValue::Sequence(options));

    Ok((fields, message_offset))
}

pub struct DhcpProtocol {
    kind: Kind,
    metadata: ProtocolMetadata,
}

impl DhcpProtocol {
    pub fn new(kind: Kind) -> Result<Self> {
        let (id, name) = match kind {
            Kind::Bootp => ("bootp", "Bootstrap Protocol"),

            Kind::Dhcp => ("dhcp", "Dynamic Host Configuration Protocol"),

            Kind::Dhcpv6 => ("dhcpv6", "DHCP for IPv6"),
        };

        let definitions = if kind == Kind::Dhcpv6 {
            vec![("message_type", 8), ("xid", 24)]
        } else {
            vec![
                ("op", 8),
                ("htype", 8),
                ("hlen", 8),
                ("hops", 8),
                ("xid", 32),
                ("flags", 16),
            ]
        };

        let fields = definitions
            .into_iter()
            .map(|(name, width)| FieldMetadata {
                name: name.into(),
                description: name.into(),
                kind: FieldKind::Unsigned,
                bit_width: Some(width),
                required: true,
            })
            .collect();

        Ok(Self {
            kind,

            metadata: ProtocolMetadata {
                id: ProtocolId::new(id)?,
                name: name.into(),
                description: name.into(),
                fields,
                references: Vec::new(),
            },
        })
    }
}

impl Protocol for DhcpProtocol {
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

        let parsed = parse(self.kind, data)?;
        if let Some(FieldValue::Sequence(options)) = parsed.get("options") {
            limits.check_collection_items(options.len())?;
        }
        let fields = super::dhcp_codec::with_wire(parsed, data);
        limits.check_fields(fields.len())?;
        Ok(DecodedLayer {
            fields,
            consumed: data.len(),
            next: None,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        super::dhcp_codec::encode(self.kind, fields, payload, limits)
    }

    fn field_span(&self, name: &str, _fields: &Fields) -> Option<FieldSpan> {
        let (start, width) = if self.kind == Kind::Dhcpv6 {
            match name {
                "message_type" => (0, 8),
                "xid" => (8, 24),
                _ => return None,
            }
        } else {
            match name {
                "op" => (0, 8),
                "htype" => (8, 8),
                "hlen" => (16, 8),
                "hops" => (24, 8),
                "xid" => (32, 32),
                "flags" => (80, 16),
                "ciaddr" => (96, 32),
                "yiaddr" => (128, 32),
                "siaddr" => (160, 32),
                "giaddr" => (192, 32),
                _ => return None,
            }
        };

        FieldSpan::new(start, width).ok()
    }
}
