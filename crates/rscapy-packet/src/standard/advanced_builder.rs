use std::net::{Ipv4Addr, Ipv6Addr};

use rscapy_core::checksum::internet_checksum;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumMode {
    Automatic,
    Explicit(u16),
}

#[derive(Debug, Clone, Copy)]
pub enum Network {
    Ipv4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
    },

    Ipv6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
    },
}

impl Network {
    fn checksum(self, protocol: u8, segment: &[u8]) -> Result<u16, String> {
        let mut pseudo = Vec::new();

        match self {
            Self::Ipv4 {
                source,
                destination,
            } => {
                let length =
                    u16::try_from(segment.len()).map_err(|_| "Transport segment too large")?;

                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&[0, protocol]);
                pseudo.extend_from_slice(&length.to_be_bytes());
            }

            Self::Ipv6 {
                source,
                destination,
            } => {
                let length =
                    u32::try_from(segment.len()).map_err(|_| "Transport segment too large")?;

                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&length.to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, protocol]);
            }
        }

        pseudo.extend_from_slice(segment);

        Ok(internet_checksum(&pseudo))
    }
}

pub fn ethernet(
    source: [u8; 6],
    destination: [u8; 6],
    ethertype: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() > 65575 {
        return Err("Ethernet payload exceeds builder limit".into());
    }

    let mut packet = Vec::with_capacity(14 + payload.len());

    packet.extend_from_slice(&destination);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&ethertype.to_be_bytes());
    packet.extend_from_slice(payload);

    Ok(packet)
}

pub fn vlan(
    priority: u8,
    dei: bool,
    identifier: u16,
    ethertype: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if priority > 7 || identifier > 4095 {
        return Err("Invalid VLAN fields".into());
    }

    if payload.len() > 65575 {
        return Err("VLAN payload exceeds builder limit".into());
    }

    let tci = (u16::from(priority) << 13) | (u16::from(dei) << 12) | identifier;

    let mut packet = Vec::new();

    packet.extend_from_slice(&tci.to_be_bytes());
    packet.extend_from_slice(&ethertype.to_be_bytes());
    packet.extend_from_slice(payload);

    Ok(packet)
}

#[derive(Debug, Clone, Copy)]
pub struct UdpConfig {
    pub source_port: u16,
    pub destination_port: u16,
    pub checksum: ChecksumMode,
}

pub fn udp(network: Network, config: UdpConfig, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > 65527 {
        return Err("UDP payload too large".into());
    }

    let length = (8 + payload.len()) as u16;

    let mut packet = Vec::new();

    packet.extend_from_slice(&config.source_port.to_be_bytes());
    packet.extend_from_slice(&config.destination_port.to_be_bytes());
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);

    let checksum = match config.checksum {
        ChecksumMode::Automatic => {
            let checksum = network.checksum(17, &packet)?;

            if checksum == 0 { 65535 } else { checksum }
        }

        ChecksumMode::Explicit(checksum) => checksum,
    };

    packet[6..8].copy_from_slice(&checksum.to_be_bytes());

    Ok(packet)
}

#[derive(Debug, Clone, Copy)]
pub struct TcpConfig {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u8,
    pub window: u16,
    pub urgent: u16,
    pub checksum: ChecksumMode,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            source_port: 49152,
            destination_port: 80,
            sequence: 0,
            acknowledgment: 0,
            flags: 2,
            window: 65535,
            urgent: 0,
            checksum: ChecksumMode::Automatic,
        }
    }
}

pub fn tcp(
    network: Network,
    config: TcpConfig,
    options: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if options.len() > 40 || !options.len().is_multiple_of(4) {
        return Err("Invalid TCP option alignment or length".into());
    }

    if payload.len() > 65535 - 20 - options.len() {
        return Err("TCP payload too large".into());
    }

    let header = 20 + options.len();

    let mut packet = vec![0u8; header];

    packet[0..2].copy_from_slice(&config.source_port.to_be_bytes());

    packet[2..4].copy_from_slice(&config.destination_port.to_be_bytes());

    packet[4..8].copy_from_slice(&config.sequence.to_be_bytes());

    packet[8..12].copy_from_slice(&config.acknowledgment.to_be_bytes());

    packet[12] = ((header / 4) as u8) << 4;
    packet[13] = config.flags;

    packet[14..16].copy_from_slice(&config.window.to_be_bytes());

    packet[18..20].copy_from_slice(&config.urgent.to_be_bytes());

    packet[20..].copy_from_slice(options);

    packet.extend_from_slice(payload);

    let checksum = match config.checksum {
        ChecksumMode::Automatic => network.checksum(6, &packet)?,

        ChecksumMode::Explicit(checksum) => checksum,
    };

    packet[16..18].copy_from_slice(&checksum.to_be_bytes());

    Ok(packet)
}

#[derive(Debug, Clone, Copy)]
pub struct Ipv4Config {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub identification: u16,
    pub flags_fragment: u16,
    pub checksum: ChecksumMode,
}

pub fn ipv4(config: Ipv4Config, options: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
    if options.len() > 40 || !options.len().is_multiple_of(4) {
        return Err("Invalid IPv4 option alignment or length".into());
    }

    let header = 20 + options.len();

    if payload.len() > 65535 - header {
        return Err("IPv4 payload too large".into());
    }

    let total = (header + payload.len()) as u16;

    let mut packet = vec![0u8; header];

    packet[0] = 0x40 | (header / 4) as u8;

    packet[2..4].copy_from_slice(&total.to_be_bytes());

    packet[4..6].copy_from_slice(&config.identification.to_be_bytes());

    packet[6..8].copy_from_slice(&config.flags_fragment.to_be_bytes());

    packet[8] = config.ttl;
    packet[9] = config.protocol;

    packet[12..16].copy_from_slice(&config.source.octets());
    packet[16..20].copy_from_slice(&config.destination.octets());

    packet[20..].copy_from_slice(options);

    let checksum = match config.checksum {
        ChecksumMode::Automatic => internet_checksum(&packet),

        ChecksumMode::Explicit(checksum) => checksum,
    };

    packet[10..12].copy_from_slice(&checksum.to_be_bytes());

    packet.extend_from_slice(payload);

    Ok(packet)
}

pub fn ipv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let length = u16::try_from(payload.len()).map_err(|_| "IPv6 jumbograms unsupported")?;

    let mut packet = vec![0u8; 40];

    packet[0] = 0x60;

    packet[4..6].copy_from_slice(&length.to_be_bytes());

    packet[6] = next_header;
    packet[7] = hop_limit;

    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    packet.extend_from_slice(payload);

    Ok(packet)
}
