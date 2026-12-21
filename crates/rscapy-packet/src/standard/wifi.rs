//! Read-only dissection of captured IEEE 802.11 frames. Protected data stays opaque.
use rscapy_core::{
    error::{Error, Result},
    limits::ResourceLimits,
    metadata::{FieldKind, FieldMetadata, ProtocolMetadata},
    types::{DecodeMode, ProtocolId},
};
use rscapy_fields::value::{FieldValue, Fields};
use rscapy_registry::{
    context::DecodeContext,
    discovery::ProtocolRegistry,
    inspection::FieldSpan,
    protocol::{DecodedLayer, Protocol},
};

pub const IDS: &[&str] = &[
    "radiotap",
    "dot11",
    "dot11qos",
    "dot11beacon",
    "dot11proberesp",
    "dot11elt",
];

struct Wifi(ProtocolMetadata);

pub(super) fn register(registry: &mut ProtocolRegistry) -> Result<()> {
    use FieldKind::{Bytes, Signed, Unsigned};
    for &id in IDS {
        let (name, description, specs) = match id {
            "radiotap" => (
                "RadioTap",
                "Radio capture metadata (version 0)",
                vec![
                    ("version", Unsigned, 8),
                    ("pad", Unsigned, 8),
                    ("len", Unsigned, 16),
                    ("present", Unsigned, 32),
                    ("mac_timestamp", Unsigned, 64),
                    ("Flags", Unsigned, 8),
                    ("Rate", Unsigned, 8),
                    ("ChannelFrequency", Unsigned, 16),
                    ("ChannelFlags", Unsigned, 16),
                    ("dBm_AntSignal", Signed, 8),
                    ("fcs", Unsigned, 32),
                ],
            ),
            "dot11" => (
                "Dot11",
                "IEEE 802.11 MAC header",
                vec![
                    ("proto", Unsigned, 2),
                    ("type", Unsigned, 2),
                    ("subtype", Unsigned, 4),
                    ("FCfield", Unsigned, 8),
                    ("ID", Unsigned, 16),
                    ("addr1", Bytes, 48),
                    ("addr2", Bytes, 48),
                    ("addr3", Bytes, 48),
                    ("SC", Unsigned, 16),
                    ("addr4", Bytes, 48),
                ],
            ),
            "dot11qos" => (
                "Dot11QoS",
                "QoS data control",
                vec![
                    ("TID", Unsigned, 4),
                    ("EOSP", Unsigned, 1),
                    ("Ack_Policy", Unsigned, 2),
                    ("A_MSDU_Present", Unsigned, 1),
                    ("TXOP", Unsigned, 8),
                    ("HT_Control", Bytes, 32),
                ],
            ),
            "dot11beacon" | "dot11proberesp" => (
                if id == "dot11beacon" {
                    "Dot11Beacon"
                } else {
                    "Dot11ProbeResp"
                },
                "Management fixed parameters",
                vec![
                    ("timestamp", Unsigned, 64),
                    ("beacon_interval", Unsigned, 16),
                    ("cap", Unsigned, 16),
                ],
            ),
            "dot11elt" => (
                "Dot11Elt",
                "Length-delimited management information element",
                vec![
                    ("ID", Unsigned, 8),
                    ("len", Unsigned, 8),
                    ("info", Bytes, 0),
                ],
            ),
            _ => return Err(invalid("Unknown Wi-Fi layer")),
        };
        let fields = specs
            .into_iter()
            .map(|(field, kind, bits)| FieldMetadata {
                name: field.into(),
                description: match field {
                    "SC" => "Sequence and fragment control".into(),
                    "FCfield" => "Frame control flags".into(),
                    "Rate" => "Rate in units of 500 kbit/s".into(),
                    "ChannelFrequency" => "Frequency in MHz".into(),
                    "dBm_AntSignal" => "Antenna signal in dBm".into(),
                    "info" => "Uninterpreted information bytes".into(),
                    _ => format!("{name} {field}"),
                },
                kind,
                bit_width: (bits != 0).then_some(bits),
                required: false,
            })
            .collect();
        registry.register(Wifi(ProtocolMetadata {
            id: ProtocolId::new(id)?,
            name: name.into(),
            description: description.into(),
            fields,
            references: vec![
                if id == "radiotap" {
                    "Radiotap v0"
                } else {
                    "IEEE 802.11"
                }
                .into(),
            ],
        }))?;
    }
    Ok(())
}

fn invalid(reason: &str) -> Error {
    Error::InvalidField {
        field: "wifi".into(),
        reason: reason.into(),
    }
}

fn number(fields: &mut Fields, name: &str, value: impl Into<u128>) {
    fields.insert(name.into(), FieldValue::Unsigned(value.into()));
}

fn octets<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..)
        .and_then(|tail| tail.first_chunk())
        .copied()
        .ok_or_else(|| invalid("Truncated Wi-Fi field"))
}

fn decoded(fields: Fields, consumed: usize, next: Option<&str>) -> Result<DecodedLayer> {
    Ok(DecodedLayer {
        fields,
        consumed,
        next: next.map(ProtocolId::new).transpose()?,
    })
}

fn radio(data: &[u8]) -> Result<DecodedLayer> {
    let [version, pad, lo, hi] = octets(data, 0)?;
    if version != 0 {
        return Err(invalid("Unsupported RadioTap version"));
    }
    let len = u16::from_le_bytes([lo, hi]);
    let header = data
        .get(..usize::from(len))
        .ok_or_else(|| invalid("Truncated RadioTap header"))?;
    let present = u32::from_le_bytes(octets(header, 4)?);
    let mut fields = Fields::new();
    number(&mut fields, "version", version);
    number(&mut fields, "pad", pad);
    number(&mut fields, "len", len);
    number(&mut fields, "present", present);
    let mut word = present;
    let mut pos = 8;
    while word & 0x8000_0000 != 0 {
        word = u32::from_le_bytes(octets(header, pos)?);
        pos += 4;
    }
    // Align relative to header start after all extended presence words. Only
    // parse the known prefix; it_len skips remaining vendor/optional arguments.
    for (bit, (alignment, size)) in [(8, 8), (1, 1), (1, 1), (2, 4), (2, 2), (1, 1)]
        .into_iter()
        .enumerate()
    {
        if present & (1 << bit) == 0 {
            continue;
        }
        pos = pos.next_multiple_of(alignment);
        let value = header
            .get(pos..pos + size)
            .ok_or_else(|| invalid("Truncated RadioTap argument"))?;
        match bit {
            0 => number(
                &mut fields,
                "mac_timestamp",
                u64::from_le_bytes(octets(value, 0)?),
            ),
            1 => {
                number(&mut fields, "Flags", value[0]);
                if value[0] & 0x10 != 0 {
                    if data.len() < header.len() + 4 {
                        return Err(invalid("Missing frame check sequence"));
                    }
                    number(
                        &mut fields,
                        "fcs",
                        u32::from_le_bytes(octets(data, data.len() - 4)?),
                    );
                }
            }
            2 => number(&mut fields, "Rate", value[0]),
            3 => {
                number(
                    &mut fields,
                    "ChannelFrequency",
                    u16::from_le_bytes(octets(value, 0)?),
                );
                number(
                    &mut fields,
                    "ChannelFlags",
                    u16::from_le_bytes(octets(value, 2)?),
                );
            }
            5 => {
                fields.insert(
                    "dBm_AntSignal".into(),
                    FieldValue::Signed(i128::from(value[0] as i8)),
                );
            }
            _ => {}
        }
        pos += size;
    }
    decoded(fields, header.len(), Some("dot11"))
}

fn mac(data: &[u8]) -> Result<DecodedLayer> {
    let [fc, flags] = octets(data, 0)?;
    if fc & 3 != 0 {
        return Err(invalid("Unsupported MAC version"));
    }
    let kind = (fc >> 2) & 3;
    let subtype = fc >> 4;
    let len = match (kind, subtype) {
        (1, 12 | 13) => 10,
        (1, 8..=11 | 14 | 15) => 16,
        (2, _) if flags & 3 == 3 => 30,
        (0 | 2, _) => 24,
        _ => return Err(invalid("Unsupported MAC frame layout")),
    };
    let header = data
        .get(..len)
        .ok_or_else(|| invalid("Truncated MAC header"))?;
    let mut fields = Fields::new();
    number(&mut fields, "proto", fc & 3);
    number(&mut fields, "type", kind);
    number(&mut fields, "subtype", subtype);
    number(&mut fields, "FCfield", flags);
    number(&mut fields, "ID", u16::from_le_bytes(octets(header, 2)?));
    for (name, start) in [("addr1", 4), ("addr2", 10), ("addr3", 16), ("addr4", 24)] {
        if let Some(addr) = header.get(start..start + 6) {
            fields.insert(name.into(), FieldValue::Bytes(addr.to_vec()));
        }
    }
    if kind != 1 {
        number(&mut fields, "SC", u16::from_le_bytes(octets(header, 22)?));
    }
    // Only decode management bodies when unprotected, unfragmented and not
    // carrying the optional ordered management control header.
    let next = if kind == 2 && subtype & 8 != 0 {
        Some("dot11qos")
    } else if kind == 0 && flags & 0xc4 == 0 && header[22] & 15 == 0 {
        match subtype {
            8 => Some("dot11beacon"),
            5 => Some("dot11proberesp"),
            4 if data.len() > len => Some("dot11elt"),
            _ => None,
        }
    } else {
        None
    };
    decoded(fields, len, next)
}

fn qos(data: &[u8], ordered: bool) -> Result<DecodedLayer> {
    let [control, txop] = octets(data, 0)?;
    let mut fields = Fields::new();
    number(&mut fields, "TID", control & 15);
    number(&mut fields, "EOSP", (control >> 4) & 1);
    number(&mut fields, "Ack_Policy", (control >> 5) & 3);
    number(&mut fields, "A_MSDU_Present", control >> 7);
    number(&mut fields, "TXOP", txop);
    if ordered {
        fields.insert(
            "HT_Control".into(),
            FieldValue::Bytes(octets::<4>(data, 2)?.to_vec()),
        );
    }
    decoded(fields, if ordered { 6 } else { 2 }, None)
}

fn parameters(data: &[u8]) -> Result<DecodedLayer> {
    let mut fields = Fields::new();
    number(
        &mut fields,
        "timestamp",
        u64::from_le_bytes(octets(data, 0)?),
    );
    number(
        &mut fields,
        "beacon_interval",
        u16::from_le_bytes(octets(data, 8)?),
    );
    number(&mut fields, "cap", u16::from_le_bytes(octets(data, 10)?));
    decoded(fields, 12, (data.len() > 12).then_some("dot11elt"))
}

fn element(data: &[u8]) -> Result<DecodedLayer> {
    let [id, len] = octets(data, 0)?;
    let end = 2 + usize::from(len);
    let info = data
        .get(2..end)
        .ok_or_else(|| invalid("Truncated information element"))?;
    let mut fields = Fields::new();
    number(&mut fields, "ID", id);
    number(&mut fields, "len", len);
    fields.insert("info".into(), FieldValue::Bytes(info.to_vec()));
    decoded(fields, end, (data.len() > end).then_some("dot11elt"))
}

impl Protocol for Wifi {
    fn capabilities(&self) -> rscapy_registry::protocol::CodecCapabilities {
        rscapy_registry::protocol::CodecCapabilities::new(false, true)
    }

    fn metadata(&self) -> &ProtocolMetadata {
        &self.0
    }

    fn trailer_len(&self, fields: &Fields) -> usize {
        if self.0.id.as_str() == "radiotap" && fields.contains_key("fcs") {
            4
        } else {
            0
        }
    }

    fn decode_with_context(
        &self,
        data: &[u8],
        context: &DecodeContext<'_>,
    ) -> Result<DecodedLayer> {
        if self.0.id.as_str() == "dot11qos" {
            let flags = context.parents.last().and_then(|p| p.fields.get("FCfield"));
            if matches!(flags, Some(FieldValue::Unsigned(value)) if value & 0x80 != 0) {
                return qos(data, true);
            }
        }
        self.decode(data, context.mode, context.limits)
    }

    fn decode(
        &self,
        data: &[u8],
        _mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;
        match self.0.id.as_str() {
            "radiotap" => radio(data),
            "dot11" => mac(data),
            "dot11qos" => qos(data, false),
            "dot11beacon" | "dot11proberesp" => parameters(data),
            "dot11elt" => element(data),
            _ => Err(invalid("Unknown Wi-Fi layer")),
        }
    }

    fn field_span(&self, name: &str, fields: &Fields) -> Option<FieldSpan> {
        let (offset, len) = match (self.0.id.as_str(), name) {
            ("radiotap", "version") | ("dot11elt", "ID") => (0, 1),
            ("radiotap", "pad")
            | ("dot11elt", "len")
            | ("dot11", "FCfield")
            | ("dot11qos", "TXOP") => (1, 1),
            ("radiotap", "len") | ("dot11", "ID") => (2, 2),
            ("radiotap", "present") => (4, 4),
            ("dot11", "addr1") => (4, 6),
            ("dot11", "addr2") => (10, 6),
            ("dot11", "addr3") => (16, 6),
            ("dot11", "addr4") => (24, 6),
            ("dot11", "SC") => (22, 2),
            ("dot11beacon" | "dot11proberesp", "timestamp") => (0, 8),
            ("dot11beacon" | "dot11proberesp", "beacon_interval") => (8, 2),
            ("dot11beacon" | "dot11proberesp", "cap") => (10, 2),
            ("dot11elt", "info") => {
                let FieldValue::Bytes(info) = fields.get(name)? else {
                    return None;
                };
                (2, info.len())
            }
            _ => return None,
        };
        FieldSpan::new(offset * 8, len * 8).ok()
    }

    fn encode(
        &self,
        _fields: &Fields,
        _payload: &[u8],
        _limits: &ResourceLimits,
    ) -> Result<Vec<u8>> {
        Err(Error::UnsupportedOperation {
            operation: "Wi-Fi layers are decode-only".into(),
        })
    }
}
