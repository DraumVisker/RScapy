use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{
    ipv6_extensions,
    tcp_session::{TcpFlags, TcpSegment},
};

pub fn from_ip(data: &[u8]) -> Result<TcpSegment, String> {
    let version = *data.first().ok_or("Empty IP packet")? >> 4;

    let (source, destination, start, end) = match version {
        4 => {
            if data.len() < 20 {
                return Err("Truncated IPv4 header".into());
            }

            let header = usize::from(data[0] & 15) * 4;

            let total = usize::from(u16::from_be_bytes([data[2], data[3]]));

            if header < 20 || total < header || total > data.len() {
                return Err("Invalid IPv4 boundaries".into());
            }

            let fragment = u16::from_be_bytes([data[6], data[7]]);

            if fragment & 0x3fff != 0 {
                return Err("IPv4 reassembly required".into());
            }

            if data[9] != 6 {
                return Err("Not a TCP packet".into());
            }

            let source = Ipv4Addr::new(data[12], data[13], data[14], data[15]);

            let destination = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

            (IpAddr::V4(source), IpAddr::V4(destination), header, total)
        }

        6 => {
            let chain = ipv6_extensions::parse(data)?;

            if chain.requires_reassembly {
                return Err("IPv6 reassembly required".into());
            }

            if chain.upper_protocol != 6 {
                return Err("Not an IPv6 TCP packet".into());
            }

            if chain.headers.iter().any(|header| {
                header.kind == ipv6_extensions::ExtensionKind::Routing
                    || header
                        .options
                        .iter()
                        .any(|option| matches!(option.code, 0xc2 | 0xc9))
            }) {
                return Err("Special IPv6 endpoint handling required".into());
            }

            let source: [u8; 16] = data[8..24].try_into().map_err(|_| "Invalid IPv6 source")?;

            let destination: [u8; 16] = data[24..40]
                .try_into()
                .map_err(|_| "Invalid IPv6 destination")?;

            (
                IpAddr::V6(Ipv6Addr::from(source)),
                IpAddr::V6(Ipv6Addr::from(destination)),
                chain.upper_offset,
                chain.packet_end,
            )
        }

        _ => {
            return Err("Expected IPv4 or IPv6 packet".into());
        }
    };

    let tcp = data.get(start..end).ok_or("Invalid TCP boundaries")?;

    if tcp.len() < 20 {
        return Err("Truncated TCP header".into());
    }

    let header = usize::from(tcp[12] >> 4) * 4;

    if !(20..=tcp.len()).contains(&header) {
        return Err("Invalid TCP data offset".into());
    }

    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);

    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);

    let sequence = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);

    Ok(TcpSegment {
        source: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
        sequence,
        flags: TcpFlags::from_bits(tcp[13]),
        payload: tcp[header..].to_vec(),
    })
}
