use super::TransmissionBackend;

pub const MAX_WIRE_BYTES: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireKind {
    Ethernet,
    Ipv4,
    Ipv6,
}

impl WireKind {
    pub fn from_protocol(protocol: &str) -> Result<Self, String> {
        match protocol {
            "ethernet" => Ok(Self::Ethernet),
            "ipv4" => Ok(Self::Ipv4),
            "ipv6" => Ok(Self::Ipv6),
            _ => Err("Unsupported transmission protocol".into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ethernet => "ethernet",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    pub fn link_type(self) -> i32 {
        match self {
            Self::Ethernet => 1,
            Self::Ipv4 | Self::Ipv6 => 101,
        }
    }
}

pub fn validate(kind: WireKind, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_WIRE_BYTES {
        return Err("Invalid wire size".into());
    }

    match kind {
        WireKind::Ethernet => {
            if bytes.len() < 14 {
                return Err("Truncated Ethernet header".into());
            }
        }

        WireKind::Ipv4 => {
            if bytes.len() < 20 || bytes[0] >> 4 != 4 {
                return Err("Invalid IPv4 header".into());
            }

            let header_len = usize::from(bytes[0] & 15) * 4;

            if header_len < 20 || header_len > bytes.len() {
                return Err("Invalid IPv4 header length".into());
            }

            let declared = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));

            if declared != bytes.len() {
                return Err("IPv4 total length mismatch".into());
            }
        }

        WireKind::Ipv6 => {
            if bytes.len() < 40 || bytes[0] >> 4 != 6 {
                return Err("Invalid IPv6 header".into());
            }

            let payload = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));

            if payload + 40 != bytes.len() {
                return Err("IPv6 payload length mismatch".into());
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransmissionReport {
    pub mode: String,
    pub protocol: String,
    pub packets: usize,
    pub bytes: usize,
}

impl TransmissionReport {
    pub fn render(&self) -> String {
        format!(
            "Mode: {} | Protocol: {} | Packets: {} | Bytes: {}",
            self.mode, self.protocol, self.packets, self.bytes
        )
    }
}

pub fn preview(kind: WireKind, bytes: &[u8]) -> Result<TransmissionReport, String> {
    validate(kind, bytes)?;

    Ok(TransmissionReport {
        mode: "PREVIEW - no network transmission".into(),
        protocol: kind.name().into(),
        packets: 0,
        bytes: bytes.len(),
    })
}

pub fn transmit_one(
    backend: &mut impl TransmissionBackend,
    kind: WireKind,
    bytes: &[u8],
) -> Result<(), String> {
    validate(kind, bytes)?;

    backend.transmit_frame(bytes)
}
