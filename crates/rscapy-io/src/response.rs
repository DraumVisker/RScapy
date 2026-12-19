use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::transmit::validated::{WireKind, validate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFlow {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

impl UdpFlow {
    pub fn reversed(&self, candidate: &Self) -> bool {
        self.source == candidate.destination
            && self.destination == candidate.source
            && self.source_port == candidate.destination_port
            && self.destination_port == candidate.source_port
    }
}

fn udp_ports(data: &[u8]) -> Result<(u16, u16), String> {
    if data.len() < 8 {
        return Err("Truncated UDP header".into());
    }

    let length = usize::from(u16::from_be_bytes([data[4], data[5]]));

    if length != data.len() {
        return Err("UDP length mismatch".into());
    }

    Ok((
        u16::from_be_bytes([data[0], data[1]]),
        u16::from_be_bytes([data[2], data[3]]),
    ))
}

pub fn udp_flow(kind: WireKind, bytes: &[u8]) -> Result<UdpFlow, String> {
    validate(kind, bytes)?;

    let (source, destination, transport) = match kind {
        WireKind::Ipv4 => {
            if bytes[9] != 17 {
                return Err("Expected IPv4 UDP".into());
            }

            let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);

            if fragment & 0x3fff != 0 {
                return Err("Fragmented IPv4 unsupported".into());
            }

            let offset = usize::from(bytes[0] & 15) * 4;

            (
                IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])),
                IpAddr::V4(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19])),
                &bytes[offset..],
            )
        }

        WireKind::Ipv6 => {
            if bytes[6] != 17 {
                return Err("Expected IPv6 UDP without extensions".into());
            }

            let source: [u8; 16] = bytes[8..24].try_into().map_err(|_| "Invalid IPv6 source")?;

            let destination: [u8; 16] = bytes[24..40]
                .try_into()
                .map_err(|_| "Invalid IPv6 destination")?;

            (
                IpAddr::V6(Ipv6Addr::from(source)),
                IpAddr::V6(Ipv6Addr::from(destination)),
                &bytes[40..],
            )
        }

        WireKind::Ethernet => {
            return Err("Ethernet response matching not supported".into());
        }
    };

    let (source_port, destination_port) = udp_ports(transport)?;

    Ok(UdpFlow {
        source,
        destination,
        source_port,
        destination_port,
    })
}

pub fn matches_response(
    request_kind: WireKind,
    request: &[u8],
    response_kind: WireKind,
    response: &[u8],
) -> Result<bool, String> {
    let request = udp_flow(request_kind, request)?;

    let response = udp_flow(response_kind, response)?;

    Ok(request.reversed(&response))
}
