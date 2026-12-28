use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::metadata::{FieldKind, FieldMetadata, ProtocolMetadata};
use rscapy_core::types::{DecodeMode, ProtocolId};

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_registry::binding::LayerBindings;
use rscapy_registry::discovery::ProtocolRegistry;
use rscapy_registry::inspection::FieldSpan;
use rscapy_registry::protocol::{DecodedLayer, Protocol};

pub mod analysis;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ethernet,
    Arp,
    Vlan,
    Ipv4,
    Ipv6,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    description: &'static str,
    offset: usize,
    width: usize,
    binary: bool,
}

impl Spec {
    const fn n(name: &'static str, description: &'static str, offset: usize, width: usize) -> Self {
        Self {
            name,
            description,
            offset,
            width,
            binary: false,
        }
    }

    const fn b(name: &'static str, description: &'static str, offset: usize, width: usize) -> Self {
        Self {
            name,
            description,
            offset,
            width,
            binary: true,
        }
    }
}

const ETHERNET: &[Spec] = &[
    Spec::b("dst", "Destination MAC address", 0, 48),
    Spec::b("src", "Source MAC address", 48, 48),
    Spec::n("ethertype", "Encapsulated protocol", 96, 16),
];

const ARP: &[Spec] = &[
    Spec::n("htype", "Hardware type", 0, 16),
    Spec::n("ptype", "Protocol type", 16, 16),
    Spec::n("hlen", "Hardware address length", 32, 8),
    Spec::n("plen", "Protocol address length", 40, 8),
    Spec::n("operation", "ARP operation", 48, 16),
];

const VLAN: &[Spec] = &[
    Spec::n("pcp", "Priority code point", 0, 3),
    Spec::n("dei", "Drop eligible indicator", 3, 1),
    Spec::n("vid", "VLAN identifier", 4, 12),
    Spec::n("ethertype", "Encapsulated protocol", 16, 16),
];

const IPV4: &[Spec] = &[
    Spec::n("version", "IP version", 0, 4),
    Spec::n("ihl", "Header length in words", 4, 4),
    Spec::n("dscp", "Differentiated services", 8, 6),
    Spec::n("ecn", "Congestion notification", 14, 2),
    Spec::n("length", "Total packet length", 16, 16),
    Spec::n("id", "Fragment identifier", 32, 16),
    Spec::n("flags", "Fragmentation flags", 48, 3),
    Spec::n("fragment", "Fragment offset", 51, 13),
    Spec::n("ttl", "Time to live", 64, 8),
    Spec::n("protocol", "Next protocol", 72, 8),
    Spec::n("checksum", "Header checksum", 80, 16),
    Spec::b("src", "Source IPv4 address", 96, 32),
    Spec::b("dst", "Destination IPv4 address", 128, 32),
];

const IPV6: &[Spec] = &[
    Spec::n("version", "IP version", 0, 4),
    Spec::n("traffic_class", "Traffic class", 4, 8),
    Spec::n("flow_label", "Flow label", 12, 20),
    Spec::n("payload_length", "Payload length", 32, 16),
    Spec::n("next_header", "Next header", 48, 8),
    Spec::n("hop_limit", "Hop limit", 56, 8),
    Spec::b("src", "Source IPv6 address", 64, 128),
    Spec::b("dst", "Destination IPv6 address", 192, 128),
];

const TCP: &[Spec] = &[
    Spec::n("sport", "Source port", 0, 16),
    Spec::n("dport", "Destination port", 16, 16),
    Spec::n("seq", "Sequence number", 32, 32),
    Spec::n("ack", "Acknowledgment number", 64, 32),
    Spec::n("data_offset", "Header length in words", 96, 4),
    Spec::n("reserved", "Reserved bits", 100, 4),
    Spec::n("flags", "Control flags", 104, 8),
    Spec::n("window", "Receive window", 112, 16),
    Spec::n("checksum", "TCP checksum", 128, 16),
    Spec::n("urgent", "Urgent pointer", 144, 16),
];

const UDP: &[Spec] = &[
    Spec::n("sport", "Source port", 0, 16),
    Spec::n("dport", "Destination port", 16, 16),
    Spec::n("length", "Datagram length", 32, 16),
    Spec::n("checksum", "UDP checksum", 48, 16),
];

const ICMP: &[Spec] = &[
    Spec::n("type", "Message type", 0, 8),
    Spec::n("code", "Message code", 8, 8),
    Spec::n("checksum", "Message checksum", 16, 16),
];

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Ethernet => "ethernet",
            Self::Arp => "arp",
            Self::Vlan => "vlan",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmpv6 => "icmpv6",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Ethernet => "Ethernet II",
            Self::Arp => "Address Resolution Protocol",
            Self::Vlan => "IEEE 802.1Q VLAN",
            Self::Ipv4 => "Internet Protocol v4",
            Self::Ipv6 => "Internet Protocol v6",
            Self::Tcp => "Transmission Control Protocol",
            Self::Udp => "User Datagram Protocol",
            Self::Icmp => "Internet Control Message Protocol",
            Self::Icmpv6 => "ICMPv6",
        }
    }

    fn specs(self) -> &'static [Spec] {
        match self {
            Self::Ethernet => ETHERNET,
            Self::Arp => ARP,
            Self::Vlan => VLAN,
            Self::Ipv4 => IPV4,
            Self::Ipv6 => IPV6,
            Self::Tcp => TCP,
            Self::Udp => UDP,
            Self::Icmp | Self::Icmpv6 => ICMP,
        }
    }

    fn minimum(self) -> usize {
        match self {
            Self::Ethernet => 14,
            Self::Arp | Self::Udp => 8,
            Self::Vlan | Self::Icmp | Self::Icmpv6 => 4,
            Self::Ipv4 | Self::Tcp => 20,
            Self::Ipv6 => 40,
        }
    }
}

pub struct StandardProtocol {
    kind: Kind,
    metadata: ProtocolMetadata,
}

fn invalid(field: &str, reason: &str) -> Error {
    Error::InvalidField {
        field: field.into(),
        reason: reason.into(),
    }
}

fn require(data: &[u8], length: usize) -> Result<()> {
    if data.len() < length {
        return Err(Error::UnexpectedEof {
            offset: 0,
            expected: length,
            remaining: data.len(),
        });
    }

    Ok(())
}

fn read_bits(data: &[u8], offset: usize, width: usize) -> u128 {
    let mut value = 0u128;

    for index in offset..offset + width {
        let bit = (data[index / 8] >> (7 - index % 8)) & 1;
        value = (value << 1) | u128::from(bit);
    }

    value
}

fn write_bits(data: &mut [u8], offset: usize, width: usize, value: u128) {
    for index in 0..width {
        let position = offset + index;
        let shift = 7 - position % 8;
        let mask = 1u8 << shift;
        let bit = ((value >> (width - index - 1)) & 1) as u8;

        data[position / 8] = (data[position / 8] & !mask) | (bit << shift);
    }
}

fn number(fields: &Fields, name: &str) -> Option<u128> {
    match fields.get(name) {
        Some(FieldValue::Unsigned(value)) => Some(*value),
        _ => None,
    }
}

fn ether_next(value: u128) -> Option<ProtocolId> {
    let name = match value {
        0x0800 => "ipv4",
        0x0806 => "arp",
        0x8035 => "rarp",
        0x86dd => "ipv6",
        0x8100 | 0x88a8 => "vlan",
        _ => return None,
    };

    ProtocolId::new(name).ok()
}

fn ip_next(value: u128, ipv6: bool) -> Option<ProtocolId> {
    let name = match value {
        6 => "tcp",
        17 => "udp",
        1 if !ipv6 => "icmp",
        58 if ipv6 => "icmpv6",
        _ => return None,
    };

    ProtocolId::new(name).ok()
}

impl StandardProtocol {
    pub fn new(kind: Kind) -> Result<Self> {
        let mut fields: Vec<_> = kind
            .specs()
            .iter()
            .map(|spec| FieldMetadata {
                name: spec.name.into(),
                description: spec.description.into(),
                kind: if spec.binary {
                    FieldKind::Bytes
                } else {
                    FieldKind::Unsigned
                },
                bit_width: Some(spec.width),
                required: true,
            })
            .collect();

        if kind == Kind::Arp {
            for (name, description) in [
                ("sha", "Sender hardware address"),
                ("spa", "Sender protocol address"),
                ("tha", "Target hardware address"),
                ("tpa", "Target protocol address"),
            ] {
                fields.push(FieldMetadata {
                    name: name.into(),
                    description: description.into(),
                    kind: FieldKind::Bytes,
                    bit_width: None,
                    required: true,
                });
            }
        }

        Ok(Self {
            kind,
            metadata: ProtocolMetadata {
                id: ProtocolId::new(kind.id())?,
                name: kind.name().into(),
                description: format!("{} base header", kind.name()),
                fields,
                references: Vec::new(),
            },
        })
    }

    /// RFC 903 uses the ARP wire layout with a distinct EtherType and operations.
    pub fn rarp() -> Result<Self> {
        let mut protocol = Self::new(Kind::Arp)?;
        let metadata = &mut protocol.metadata;
        metadata.id = ProtocolId::new("rarp")?;
        metadata.name = "Reverse Address Resolution Protocol".into();
        metadata.description = "RFC 903 reverse address resolution request or reply".into();
        for field in &mut metadata.fields {
            if field.name == "operation" {
                field.description = "RARP operation (3 request, 4 reply)".into();
            }
        }
        Ok(protocol)
    }

    fn is_rarp(&self) -> bool {
        self.metadata.id.as_str() == "rarp"
    }

    fn validate_rarp(header: &[u8]) -> Result<()> {
        if header[4] == 0 || (header[0..2] == [0, 1] && header[4] != 6) {
            return Err(invalid("hlen", "Invalid RARP hardware address length"));
        }
        if header[5] == 0 || (header[2..4] == [8, 0] && header[5] != 4) {
            return Err(invalid("plen", "Invalid RARP protocol address length"));
        }
        if !matches!(u16::from_be_bytes([header[6], header[7]]), 1..=4) {
            return Err(invalid("operation", "Undefined RFC 903 operation"));
        }
        Ok(())
    }

    fn header_length(&self, data: &[u8]) -> Result<usize> {
        require(data, self.kind.minimum())?;

        let length = match self.kind {
            Kind::Ipv4 => usize::from(data[0] & 15) * 4,
            Kind::Tcp => usize::from(data[12] >> 4) * 4,
            Kind::Arp => 8 + 2 * (usize::from(data[4]) + usize::from(data[5])),
            _ => self.kind.minimum(),
        };

        if length < self.kind.minimum() {
            return Err(invalid("header_length", "Header below minimum length"));
        }

        require(data, length)?;

        Ok(length)
    }

    fn next(&self, fields: &Fields, size: usize, header: usize) -> Option<ProtocolId> {
        if size <= header {
            return None;
        }

        match self.kind {
            Kind::Ethernet | Kind::Vlan => ether_next(number(fields, "ethertype")?),

            Kind::Ipv4 => {
                if number(fields, "fragment")? != 0
                    || number(fields, "flags")? & 1 != 0
                    || number(fields, "length")? != size as u128
                {
                    return None;
                }

                ip_next(number(fields, "protocol")?, false)
            }

            Kind::Ipv6 => {
                if number(fields, "payload_length")? != (size - header) as u128 {
                    return None;
                }

                ip_next(number(fields, "next_header")?, true)
            }

            _ => None,
        }
    }
}

impl Protocol for StandardProtocol {
    fn capabilities(&self) -> rscapy_registry::protocol::CodecCapabilities {
        rscapy_registry::protocol::CodecCapabilities::new(true, true)
    }

    fn metadata(&self) -> &ProtocolMetadata {
        &self.metadata
    }

    fn decode(
        &self,
        data: &[u8],
        mode: DecodeMode,
        limits: &ResourceLimits,
    ) -> Result<DecodedLayer> {
        limits.check_packet_size(data.len())?;

        let length = self.header_length(data)?;
        let mut fields = Fields::new();

        for spec in self.kind.specs() {
            let value = if spec.binary {
                let start = spec.offset / 8;

                FieldValue::Bytes(data[start..start + spec.width / 8].to_vec())
            } else {
                FieldValue::Unsigned(read_bits(data, spec.offset, spec.width))
            };

            fields.insert(spec.name.into(), value);
        }

        fields.insert("_header".into(), FieldValue::Bytes(data[..length].to_vec()));

        if self.kind == Kind::Arp {
            let h = usize::from(data[4]);
            let p = usize::from(data[5]);
            let mut offset = 8;

            for (name, width) in [("sha", h), ("spa", p), ("tha", h), ("tpa", p)] {
                fields.insert(
                    name.into(),
                    FieldValue::Bytes(data[offset..offset + width].to_vec()),
                );

                offset += width;
            }
        }

        if mode == DecodeMode::Strict {
            if self.is_rarp() {
                Self::validate_rarp(data)?;
            }
            self.validate_fields(&fields)?;

            let valid = match self.kind {
                Kind::Ipv4 => {
                    let declared = number(&fields, "length").unwrap_or(0);

                    declared >= length as u128 && declared <= data.len() as u128
                }

                Kind::Ipv6 => {
                    number(&fields, "payload_length").unwrap_or(0) <= (data.len() - 40) as u128
                }

                Kind::Udp => {
                    let declared = number(&fields, "length").unwrap_or(0);

                    declared >= 8 && declared <= data.len() as u128
                }

                _ => true,
            };

            if !valid {
                return Err(invalid(
                    "length",
                    "Declared length conflicts with captured data",
                ));
            }
        }

        limits.check_fields(fields.len())?;

        let next = self.next(&fields, data.len(), length);

        Ok(DecodedLayer {
            fields,
            consumed: length,
            next,
        })
    }

    fn encode(&self, fields: &Fields, payload: &[u8], limits: &ResourceLimits) -> Result<Vec<u8>> {
        let mut header = match fields.get("_header") {
            Some(FieldValue::Bytes(bytes)) => {
                limits.check_packet_size(bytes.len())?;
                bytes.clone()
            }

            None => {
                let mut bytes = vec![0; self.kind.minimum()];

                match self.kind {
                    Kind::Ipv4 => {
                        bytes[0] = 0x45;
                        bytes[8] = 64;
                    }

                    Kind::Ipv6 => {
                        bytes[0] = 0x60;
                        bytes[7] = 64;
                    }

                    Kind::Tcp => bytes[12] = 0x50,

                    Kind::Arp => {
                        bytes.resize(28, 0);
                        bytes[0..2].copy_from_slice(&1u16.to_be_bytes());
                        bytes[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        bytes[4] = 6;
                        bytes[5] = 4;
                        bytes[7] = if self.is_rarp() { 3 } else { 1 };
                    }

                    _ => {}
                }

                bytes
            }

            _ => return Err(invalid("_header", "Expected binary template")),
        };

        require(&header, self.kind.minimum())?;

        for spec in self.kind.specs() {
            match fields.get(spec.name) {
                Some(FieldValue::Unsigned(value)) if !spec.binary => {
                    if spec.width < 128 && *value >= (1u128 << spec.width) {
                        return Err(invalid(spec.name, "Value exceeds field width"));
                    }

                    write_bits(&mut header, spec.offset, spec.width, *value);
                }

                Some(FieldValue::Bytes(value)) if spec.binary => {
                    if value.len() != spec.width / 8 {
                        return Err(invalid(spec.name, "Invalid binary field width"));
                    }

                    let offset = spec.offset / 8;

                    header[offset..offset + value.len()].copy_from_slice(value);
                }

                None | Some(FieldValue::Auto) => {}

                _ => return Err(invalid(spec.name, "Unexpected field type")),
            }
        }

        if self.kind == Kind::Arp {
            let size = 8 + 2 * (usize::from(header[4]) + usize::from(header[5]));
            if fields.contains_key("_header") {
                if header.len() != size {
                    return Err(invalid(
                        "_header",
                        "Address lengths conflict with ARP or RARP template",
                    ));
                }
            } else {
                if self.is_rarp() {
                    Self::validate_rarp(&header)?;
                }
                limits.check_packet_size(size)?;
                header.resize(size, 0);
            }
        }
        let total = header
            .len()
            .checked_add(payload.len())
            .ok_or(Error::ArithmeticOverflow)?;

        limits.check_packet_size(total)?;

        match self.kind {
            Kind::Ipv4 => {
                if number(fields, "length").is_none() {
                    let length = u16::try_from(total)
                        .map_err(|_| invalid("length", "IPv4 packet too large"))?;

                    header[2..4].copy_from_slice(&length.to_be_bytes());
                }

                if number(fields, "checksum").is_none() {
                    header[10..12].fill(0);

                    let checksum = rscapy_core::checksum::internet_checksum(&header);

                    header[10..12].copy_from_slice(&checksum.to_be_bytes());
                }
            }

            Kind::Ipv6 if number(fields, "payload_length").is_none() => {
                let length = u16::try_from(payload.len())
                    .map_err(|_| invalid("payload_length", "IPv6 jumbograms unsupported"))?;

                header[4..6].copy_from_slice(&length.to_be_bytes());
            }

            Kind::Udp if number(fields, "length").is_none() => {
                let length = u16::try_from(total)
                    .map_err(|_| invalid("length", "UDP datagram too large"))?;

                header[4..6].copy_from_slice(&length.to_be_bytes());
            }

            Kind::Icmp if number(fields, "checksum").is_none() => {
                header[2..4].fill(0);

                let mut checksum = rscapy_core::checksum::InternetChecksum::new();

                checksum.update(&header);
                checksum.update(payload);

                header[2..4].copy_from_slice(&checksum.finalize().to_be_bytes());
            }

            _ => {}
        }

        if self.kind == Kind::Arp {
            let h = usize::from(header[4]);
            let p = usize::from(header[5]);

            require(&header, 8 + 2 * (h + p))?;

            let mut offset = 8;

            for (name, width) in [("sha", h), ("spa", p), ("tha", h), ("tpa", p)] {
                match fields.get(name) {
                    Some(FieldValue::Bytes(bytes)) if bytes.len() == width => {
                        header[offset..offset + width].copy_from_slice(bytes);
                    }

                    None | Some(FieldValue::Auto) => {}

                    _ => return Err(invalid(name, "Invalid ARP address width")),
                }

                offset += width;
            }
        }

        header.extend_from_slice(payload);

        Ok(header)
    }

    fn validate_fields(&self, fields: &Fields) -> Result<()> {
        let expected = match self.kind {
            Kind::Ipv4 => Some(4),
            Kind::Ipv6 => Some(6),
            _ => None,
        };

        if let Some(expected) = expected
            && let Some(version) = number(fields, "version")
            && version != expected
        {
            return Err(invalid("version", "Unexpected IP version"));
        }

        Ok(())
    }

    fn field_span(&self, name: &str, fields: &Fields) -> Option<FieldSpan> {
        if let Some(spec) = self.kind.specs().iter().find(|spec| spec.name == name) {
            return FieldSpan::new(spec.offset, spec.width).ok();
        }

        if self.kind == Kind::Arp {
            let h = usize::try_from(number(fields, "hlen")?).ok()?;

            let p = usize::try_from(number(fields, "plen")?).ok()?;

            if h > 255 || p > 255 {
                return None;
            }

            let mut offset = 8;

            for (field, width) in [("sha", h), ("spa", p), ("tha", h), ("tpa", p)] {
                if field == name {
                    return FieldSpan::new(offset * 8, width * 8).ok();
                }

                offset += width;
            }
        }

        None
    }

    fn explain_layer(&self, fields: &Fields) -> Option<String> {
        let text = match self.kind {
            Kind::Arp => match number(fields, "operation") {
                Some(3) if self.is_rarp() => "RARP request: resolve the target hardware address",
                Some(4) if self.is_rarp() => "RARP reply: supplies the target protocol address",
                Some(1) => "ARP request: resolves an address",
                Some(2) => "ARP reply: supplies an address mapping",
                _ if self.is_rarp() => "RARP message with undefined operation",
                _ => "ARP message with another operation",
            },

            Kind::Tcp => match number(fields, "flags") {
                Some(2) => "TCP SYN: connection initiation",
                Some(18) => "TCP SYN-ACK: connection response",
                Some(16) => "TCP ACK: acknowledgment",
                _ => "TCP segment: inspect flags and flow context",
            },

            Kind::Udp => "UDP connectionless datagram",
            Kind::Ipv4 => "IPv4 routing and fragmentation header",
            Kind::Ipv6 => "IPv6 routing and next-header information",
            Kind::Vlan => "VLAN classification and priority tag",
            Kind::Ethernet => "Ethernet hardware addressing",
            Kind::Icmp | Kind::Icmpv6 => "Control or diagnostic message",
        };

        Some(text.into())
    }
}

pub fn registry() -> Result<ProtocolRegistry> {
    let mut registry = ProtocolRegistry::new();

    for kind in [
        Kind::Ethernet,
        Kind::Arp,
        Kind::Vlan,
        Kind::Ipv4,
        Kind::Ipv6,
        Kind::Tcp,
        Kind::Udp,
        Kind::Icmp,
        Kind::Icmpv6,
    ] {
        registry.register(StandardProtocol::new(kind)?)?;
    }

    registry.register(StandardProtocol::rarp()?)?;
    Ok(registry)
}

pub fn bindings() -> LayerBindings {
    LayerBindings::default()
}

pub mod checks;
pub mod dns;
pub mod wifi;
pub mod workbench;

pub mod construction;

pub mod advanced_builder;
pub mod boundary;
pub mod selection;

pub mod application;
pub mod dns_protocol;
pub mod framework;
pub mod options;
pub mod unified;

pub mod dhcp_protocol;

pub mod ipv6_extensions;

pub mod catalog;
pub mod dhcp_codec;
pub mod extension;
pub mod extension_protocol;
pub mod fixed;
pub mod manipulation;
pub mod profile;

pub mod extension_checks;

pub mod normalize;

pub mod tcp_binding;

pub mod lifecycle;

pub mod stream;

pub mod layer_engine;

pub mod tcp_session;

pub mod tcp_segment;

pub mod framing;

pub mod dependency;

pub mod dependency_wire;

pub mod dependency_ip;

pub mod interactive;

pub mod composition;
