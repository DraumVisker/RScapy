use super::{
    ipv6_extensions::{self, ExtensionChain, ExtensionKind},
    normalize::{self, UdpChecksum},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionType {
    HopByHop,

    Destination,
}

impl ExtensionType {
    pub fn number(self) -> u8 {
        match self {
            Self::HopByHop => 0,

            Self::Destination => 60,
        }
    }

    fn kind(self) -> ExtensionKind {
        match self {
            Self::HopByHop => ExtensionKind::HopByHop,

            Self::Destination => ExtensionKind::Destination,
        }
    }
}

fn validate(data: &[u8]) -> Result<ExtensionChain, String> {
    let chain = ipv6_extensions::parse(data)?;

    if chain.packet_end != data.len() {
        return Err("Trailing capture bytes are not supported".into());
    }

    if chain.requires_reassembly {
        return Err("Fragment reassembly required".into());
    }

    if chain.headers.iter().any(|header| {
        matches!(
            header.kind,
            ExtensionKind::Routing | ExtensionKind::Fragment
        )
    }) {
        return Err("Routing and Fragment headers require separate handling".into());
    }

    if !matches!(chain.upper_protocol, 6 | 17 | 58 | 59) {
        return Err("Unsupported upper-layer protocol".into());
    }

    if chain.upper_protocol == 59 && chain.upper_offset != chain.packet_end {
        return Err("Unexpected No Next Header payload".into());
    }

    Ok(chain)
}

fn update_length(packet: &mut [u8]) -> Result<(), String> {
    if packet.len() < 40 {
        return Err("Truncated IPv6 packet".into());
    }

    let size = u16::try_from(packet.len() - 40).map_err(|_| "IPv6 payload too large")?;

    packet[4..6].copy_from_slice(&size.to_be_bytes());

    Ok(())
}

pub fn insert_empty_extension(data: &[u8], kind: ExtensionType) -> Result<Vec<u8>, String> {
    let chain = validate(data)?;

    if chain.headers.len() >= ipv6_extensions::MAX_EXTENSIONS {
        return Err("Extension chain limit reached".into());
    }

    if chain
        .headers
        .iter()
        .any(|header| header.kind == kind.kind())
    {
        return Err("Extension already exists".into());
    }

    let position = if kind == ExtensionType::HopByHop {
        40
    } else {
        chain.upper_offset
    };

    let previous_next = if position == 40 {
        6
    } else {
        chain
            .headers
            .last()
            .ok_or("Missing preceding header")?
            .offset
    };

    let next = data[previous_next];

    let new_size = data.len().checked_add(8).ok_or("Packet size overflow")?;

    if new_size > 65575 {
        return Err("IPv6 payload limit exceeded".into());
    }

    let mut packet = Vec::with_capacity(new_size);

    packet.extend_from_slice(&data[..position]);

    packet.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);

    packet.extend_from_slice(&data[position..]);

    packet[previous_next] = kind.number();

    update_length(&mut packet)?;

    normalize::normalize(&packet, UdpChecksum::Calculate)
}

pub fn remove_extension(data: &[u8], index: usize) -> Result<Vec<u8>, String> {
    let chain = validate(data)?;

    let header = chain.headers.get(index).ok_or("Unknown extension index")?;

    if !matches!(
        header.kind,
        ExtensionKind::HopByHop | ExtensionKind::Destination
    ) {
        return Err("Unsupported extension removal".into());
    }

    let previous_next = if index == 0 {
        6
    } else {
        chain.headers[index - 1].offset
    };

    let start = header.offset;

    let end = start
        .checked_add(header.length)
        .ok_or("Extension range overflow")?;

    let mut packet = Vec::with_capacity(data.len() - header.length);

    packet.extend_from_slice(&data[..start]);

    packet.extend_from_slice(&data[end..]);

    packet[previous_next] = header.next_header;

    update_length(&mut packet)?;

    normalize::normalize(&packet, UdpChecksum::Calculate)
}
