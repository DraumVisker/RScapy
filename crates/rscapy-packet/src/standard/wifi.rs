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
    "dot11assocreq",
    "dot11assocresp",
    "dot11reassocreq",
    "dot11reassocresp",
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
                    ("Antenna", Unsigned, 8),
                    ("dBm_AntNoise", Signed, 8),
                    ("Channel", Unsigned, 0),
                    ("FCS_Present", Unsigned, 1),
                    ("BadFCS", Unsigned, 1),
                    ("fcs", Unsigned, 32),
                    ("present_ext", Bytes, 0),
                    ("notdecoded", Bytes, 0),
                    ("FHSS", Bytes, 16),
                    ("LockQuality", Unsigned, 16),
                    ("TXAttenuation", Unsigned, 16),
                    ("dB_TXAttenuation", Unsigned, 16),
                    ("dBm_TXPower", Signed, 8),
                    ("dB_AntSignal", Unsigned, 8),
                    ("dB_AntNoise", Unsigned, 8),
                    ("RXFlags", Unsigned, 16),
                    ("TXFlags", Unsigned, 16),
                    ("RTSRetries", Unsigned, 8),
                    ("DataRetries", Unsigned, 8),
                    ("XChannel", Bytes, 64),
                    ("MCS", Bytes, 24),
                    ("AMPDU", Bytes, 64),
                    ("VHT", Bytes, 96),
                    ("timestamp", Unsigned, 64),
                    ("ts_accuracy", Unsigned, 16),
                    ("ts_unit_position", Unsigned, 8),
                    ("ts_flags", Unsigned, 8),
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
                    ("protected", Unsigned, 1),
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
            "dot11assocreq" | "dot11reassocreq" => {
                let mut specs = vec![("cap", Unsigned, 16), ("listen_interval", Unsigned, 16)];
                let name = if id == "dot11reassocreq" {
                    specs.push(("current_AP", Bytes, 48));
                    "Dot11ReassoReq"
                } else {
                    "Dot11AssoReq"
                };
                (name, "Association request parameters", specs)
            }
            "dot11assocresp" | "dot11reassocresp" => (
                if id == "dot11assocresp" {
                    "Dot11AssoResp"
                } else {
                    "Dot11ReassoResp"
                },
                "Association response parameters",
                vec![
                    ("cap", Unsigned, 16),
                    ("status", Unsigned, 16),
                    ("AID", Unsigned, 14),
                    ("AID_raw", Unsigned, 16),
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
                    ("SSID", Bytes, 0),
                    ("rates", Bytes, 0),
                    ("channel", Unsigned, 8),
                    ("OUI", Bytes, 24),
                    ("extension_id", Unsigned, 8),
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

fn channel(mhz: u16) -> Option<u16> {
    match mhz {
        2484 => Some(14),
        5935 => Some(2),
        2412..=2472 if (mhz - 2407).is_multiple_of(5) => Some((mhz - 2407) / 5),
        4910..=4980 if mhz.is_multiple_of(5) => Some((mhz - 4000) / 5),
        5005..=5895 if mhz.is_multiple_of(5) => Some((mhz - 5000) / 5),
        5955..=7115 if mhz.is_multiple_of(5) => Some((mhz - 5950) / 5),
        _ => None,
    }
}

// Radiotap v0 arguments 0..=22. Stop before any layout we cannot size.
fn arguments(present: u32, mut pos: usize) -> impl Iterator<Item = (&'static str, usize, usize)> {
    [
        ("mac_timestamp", 8, 8),
        ("Flags", 1, 1),
        ("Rate", 1, 1),
        ("ChannelFrequency", 2, 4),
        ("FHSS", 2, 2),
        ("dBm_AntSignal", 1, 1),
        ("dBm_AntNoise", 1, 1),
        ("LockQuality", 2, 2),
        ("TXAttenuation", 2, 2),
        ("dB_TXAttenuation", 2, 2),
        ("dBm_TXPower", 1, 1),
        ("Antenna", 1, 1),
        ("dB_AntSignal", 1, 1),
        ("dB_AntNoise", 1, 1),
        ("RXFlags", 2, 2),
        ("TXFlags", 2, 2),
        ("RTSRetries", 1, 1),
        ("DataRetries", 1, 1),
        ("XChannel", 4, 8),
        ("MCS", 1, 3),
        ("AMPDU", 4, 8),
        ("VHT", 2, 12),
        ("timestamp", 8, 12),
    ]
    .into_iter()
    .enumerate()
    .filter_map(move |(bit, (name, align, size))| {
        if present & (1 << bit) == 0 {
            return None;
        }
        let start = pos.next_multiple_of(align);
        pos = start + size;
        Some((name, start, size))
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
    if pos > 8 {
        fields.insert(
            "present_ext".into(),
            FieldValue::Bytes(header[8..pos].to_vec()),
        );
    }
    for (name, start, size) in arguments(present, pos) {
        pos = start;
        let value = header
            .get(pos..pos + size)
            .ok_or_else(|| invalid("Truncated RadioTap argument"))?;
        match name {
            "mac_timestamp" => number(
                &mut fields,
                "mac_timestamp",
                u64::from_le_bytes(octets(value, 0)?),
            ),
            "Flags" => {
                number(&mut fields, "Flags", value[0]);
                number(&mut fields, "FCS_Present", (value[0] >> 4) & 1);
                number(&mut fields, "BadFCS", (value[0] >> 6) & 1);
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
            "ChannelFrequency" => {
                let mhz = u16::from_le_bytes(octets(value, 0)?);
                number(&mut fields, name, mhz);
                if let Some(ch) = channel(mhz) {
                    number(&mut fields, "Channel", ch);
                }
                number(
                    &mut fields,
                    "ChannelFlags",
                    u16::from_le_bytes(octets(value, 2)?),
                );
            }
            "dBm_AntSignal" | "dBm_AntNoise" | "dBm_TXPower" => {
                fields.insert(name.into(), FieldValue::Signed(i128::from(value[0] as i8)));
            }
            "timestamp" => {
                number(&mut fields, name, u64::from_le_bytes(octets(value, 0)?));
                number(
                    &mut fields,
                    "ts_accuracy",
                    u16::from_le_bytes(octets(value, 8)?),
                );
                number(&mut fields, "ts_unit_position", value[10]);
                number(&mut fields, "ts_flags", value[11]);
            }
            "FHSS" | "XChannel" | "MCS" | "AMPDU" | "VHT" => {
                fields.insert(name.into(), FieldValue::Bytes(value.to_vec()));
            }
            _ if size == 2 => number(&mut fields, name, u16::from_le_bytes(octets(value, 0)?)),
            _ => number(&mut fields, name, value[0]),
        }
        pos += size;
    }
    if pos < header.len() {
        fields.insert(
            "notdecoded".into(),
            FieldValue::Bytes(header[pos..].to_vec()),
        );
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
    number(&mut fields, "protected", (flags >> 6) & 1);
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
            0 => Some("dot11assocreq"),
            1 => Some("dot11assocresp"),
            2 => Some("dot11reassocreq"),
            3 => Some("dot11reassocresp"),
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

fn association(id: &str, data: &[u8]) -> Result<DecodedLayer> {
    let mut fields = Fields::new();
    number(&mut fields, "cap", u16::from_le_bytes(octets(data, 0)?));
    let second = u16::from_le_bytes(octets(data, 2)?);
    let len = if id.ends_with("resp") {
        number(&mut fields, "status", second);
        let aid = u16::from_le_bytes(octets(data, 4)?);
        number(&mut fields, "AID_raw", aid);
        number(&mut fields, "AID", aid & 0x3fff);
        6
    } else {
        number(&mut fields, "listen_interval", second);
        if id == "dot11reassocreq" {
            fields.insert(
                "current_AP".into(),
                FieldValue::Bytes(octets::<6>(data, 4)?.to_vec()),
            );
            10
        } else {
            4
        }
    };
    decoded(fields, len, (data.len() > len).then_some("dot11elt"))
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
    match (id, info) {
        (0, _) if len <= 32 => {
            fields.insert("SSID".into(), FieldValue::Bytes(info.to_vec()));
        }
        (1 | 50, _) => {
            fields.insert("rates".into(), FieldValue::Bytes(info.to_vec()));
        }
        (3, [ch]) => number(&mut fields, "channel", *ch),
        (221, _) if len >= 3 => {
            fields.insert("OUI".into(), FieldValue::Bytes(info[..3].to_vec()));
        }
        (255, [ext, ..]) => number(&mut fields, "extension_id", *ext),
        _ => {}
    }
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
                context.limits.check_packet_size(data.len())?;
                let layer = qos(data, true)?;
                context.limits.check_fields(layer.fields.len())?;
                return Ok(layer);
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
        let layer = match self.0.id.as_str() {
            "radiotap" => radio(data),
            "dot11" => mac(data),
            "dot11qos" => qos(data, false),
            "dot11beacon" | "dot11proberesp" => parameters(data),
            id @ ("dot11assocreq" | "dot11assocresp" | "dot11reassocreq" | "dot11reassocresp") => {
                association(id, data)
            }
            "dot11elt" => element(data),
            _ => Err(invalid("Unknown Wi-Fi layer")),
        }?;
        limits.check_fields(layer.fields.len())?;
        Ok(layer)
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
            ("radiotap", "present_ext") => {
                let FieldValue::Bytes(bytes) = fields.get(name)? else {
                    return None;
                };
                (8, bytes.len())
            }
            ("radiotap", "notdecoded") => {
                let FieldValue::Bytes(bytes) = fields.get(name)? else {
                    return None;
                };
                let FieldValue::Unsigned(len) = fields.get("len")? else {
                    return None;
                };
                (
                    usize::from(u16::try_from(*len).ok()?).checked_sub(bytes.len())?,
                    bytes.len(),
                )
            }
            ("radiotap", _) => {
                let FieldValue::Unsigned(mask) = fields.get("present")? else {
                    return None;
                };
                let start = match fields.get("present_ext") {
                    Some(FieldValue::Bytes(bytes)) => {
                        8 + usize::from(u16::try_from(bytes.len()).ok()?)
                    }
                    _ => 8,
                };
                let key = match name {
                    "BadFCS" | "FCS_Present" => "Flags",
                    "ChannelFlags" => "ChannelFrequency",
                    "ts_accuracy" | "ts_unit_position" | "ts_flags" => "timestamp",
                    _ => name,
                };
                let (_, offset, size) =
                    arguments(u32::try_from(*mask).ok()?, start).find(|arg| arg.0 == key)?;
                match name {
                    "BadFCS" => return FieldSpan::new(offset * 8 + 1, 1).ok(),
                    "FCS_Present" => return FieldSpan::new(offset * 8 + 3, 1).ok(),
                    "timestamp" => (offset, 8),
                    "ts_accuracy" => (offset + 8, 2),
                    "ts_unit_position" => (offset + 10, 1),
                    "ts_flags" => (offset + 11, 1),
                    "ChannelFlags" => (offset + 2, 2),
                    "ChannelFrequency" => (offset, 2),
                    _ => (offset, size),
                }
            }
            ("dot11", "proto") => return FieldSpan::new(6, 2).ok(),
            ("dot11", "type") => return FieldSpan::new(4, 2).ok(),
            ("dot11", "subtype") => return FieldSpan::new(0, 4).ok(),
            ("dot11", "protected") => return FieldSpan::new(9, 1).ok(),
            ("dot11qos", "TID") => return FieldSpan::new(4, 4).ok(),
            ("dot11qos", "EOSP") => return FieldSpan::new(3, 1).ok(),
            ("dot11qos", "Ack_Policy") => return FieldSpan::new(1, 2).ok(),
            ("dot11qos", "A_MSDU_Present") => return FieldSpan::new(0, 1).ok(),
            ("dot11qos", "HT_Control") => (2, 4),
            ("dot11", "addr1") => (4, 6),
            ("dot11", "addr2") => (10, 6),
            ("dot11", "addr3") => (16, 6),
            ("dot11", "addr4") => (24, 6),
            ("dot11", "SC") => (22, 2),
            ("dot11beacon" | "dot11proberesp", "timestamp") => (0, 8),
            ("dot11beacon" | "dot11proberesp", "beacon_interval") => (8, 2),
            ("dot11beacon" | "dot11proberesp", "cap") => (10, 2),
            (
                "dot11assocreq" | "dot11assocresp" | "dot11reassocreq" | "dot11reassocresp",
                "cap",
            ) => (0, 2),
            ("dot11assocreq" | "dot11reassocreq", "listen_interval")
            | ("dot11assocresp" | "dot11reassocresp", "status") => (2, 2),
            ("dot11assocresp" | "dot11reassocresp", "AID_raw") => (4, 2),
            ("dot11reassocreq", "current_AP") => (4, 6),
            ("dot11elt", "channel" | "extension_id") => (2, 1),
            ("dot11elt", "OUI") => (2, 3),
            ("dot11elt", "info" | "SSID" | "rates") => {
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
