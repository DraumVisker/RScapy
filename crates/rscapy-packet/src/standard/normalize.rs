use super::ipv6_extensions;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpChecksum {
    Calculate,
    PreserveAbsentIpv4,
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u64;

    for chunk in data.chunks(2) {
        let high = u16::from(chunk[0]) << 8;

        let low = u16::from(chunk.get(1).copied().unwrap_or(0));

        sum += u64::from(high | low);
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}

fn set_u16(data: &mut [u8], offset: usize, value: u16) {
    data[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn transport(
    ipv6: bool,
    addresses: &[u8],
    protocol: u8,
    segment: &mut [u8],
    udp_policy: UdpChecksum,
) -> Result<(), String> {
    let checksum_offset = match protocol {
        6 => {
            if segment.len() < 20 {
                return Err("Truncated TCP header".into());
            }

            let length = usize::from(segment[12] >> 4) * 4;

            if !(20..=segment.len()).contains(&length) {
                return Err("Invalid TCP data offset".into());
            }

            16
        }

        17 => {
            if segment.len() < 8 {
                return Err("Truncated UDP header".into());
            }

            let absent = segment[6] == 0 && segment[7] == 0;

            let length = u16::try_from(segment.len()).map_err(|_| "UDP length overflow")?;

            set_u16(segment, 4, length);

            if !ipv6 && absent && udp_policy == UdpChecksum::PreserveAbsentIpv4 {
                return Ok(());
            }

            6
        }

        1 if !ipv6 => {
            if segment.len() < 4 {
                return Err("Truncated ICMP header".into());
            }

            set_u16(segment, 2, 0);

            let value = checksum(segment);

            set_u16(segment, 2, value);

            return Ok(());
        }

        58 if ipv6 => {
            if segment.len() < 4 {
                return Err("Truncated ICMPv6 header".into());
            }

            2
        }

        _ => {
            return Err(format!("Unsupported transport protocol: {protocol}"));
        }
    };

    set_u16(segment, checksum_offset, 0);

    let mut pseudo = Vec::new();

    pseudo.extend_from_slice(addresses);

    if ipv6 {
        let length = u32::try_from(segment.len()).map_err(|_| "Transport length overflow")?;

        pseudo.extend_from_slice(&length.to_be_bytes());

        pseudo.extend_from_slice(&[0, 0, 0, protocol]);
    } else {
        let length = u16::try_from(segment.len()).map_err(|_| "Transport length overflow")?;

        pseudo.extend_from_slice(&[0, protocol]);

        pseudo.extend_from_slice(&length.to_be_bytes());
    }

    pseudo.extend_from_slice(segment);

    let mut value = checksum(&pseudo);

    if protocol == 17 && value == 0 {
        value = 0xffff;
    }

    set_u16(segment, checksum_offset, value);

    Ok(())
}

/// Validate the header and options used by packet repair and response matching.
/// The declared length may be shorter than the buffer during repair.
pub fn ipv4_header_len(packet: &[u8]) -> Result<usize, String> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err("Invalid or truncated IPv4 header".into());
    }
    let header = usize::from(packet[0] & 15) * 4;
    let options = packet.get(20..header).ok_or("Invalid IPv4 header length")?;
    if usize::from(u16::from_be_bytes([packet[2], packet[3]])) > packet.len() {
        return Err("Truncated IPv4 datagram".into());
    }
    for option in super::options::parse(options)? {
        match option.kind {
            0 if options[option.offset..].iter().any(|&b| b != 0) => {
                return Err("Invalid IPv4 option padding".into());
            }
            // Source routing can change the destination used in the pseudo-header.
            131 | 137 => return Err("IPv4 source routing requires explicit handling".into()),
            _ => {}
        }
    }
    Ok(header)
}

pub fn normalize(original: &[u8], udp_policy: UdpChecksum) -> Result<Vec<u8>, String> {
    if original.is_empty() || original.len() > 65575 {
        return Err("Invalid IP packet size".into());
    }

    let mut packet = original.to_vec();

    match packet[0] >> 4 {
        4 => {
            let header = ipv4_header_len(&packet)?;

            let fragment = u16::from_be_bytes([packet[6], packet[7]]);

            if fragment & 0x3fff != 0 {
                return Err("IPv4 reassembly required".into());
            }

            let length = u16::try_from(packet.len()).map_err(|_| "IPv4 length overflow")?;

            let protocol = packet[9];

            let addresses = packet[12..20].to_vec();

            set_u16(&mut packet, 2, length);

            set_u16(&mut packet, 10, 0);

            let header_checksum = checksum(&packet[..header]);

            set_u16(&mut packet, 10, header_checksum);

            transport(
                false,
                &addresses,
                protocol,
                &mut packet[header..],
                udp_policy,
            )?;
        }

        6 => {
            if packet.len() < 40 {
                return Err("Truncated IPv6 header".into());
            }

            let length =
                u16::try_from(packet.len() - 40).map_err(|_| "IPv6 jumbograms unsupported")?;

            set_u16(&mut packet, 4, length);

            let chain = ipv6_extensions::parse(&packet)?;

            if chain.requires_reassembly {
                return Err("IPv6 reassembly required".into());
            }

            if chain.headers.iter().any(|header| {
                header.kind == ipv6_extensions::ExtensionKind::Routing
                    || header
                        .options
                        .iter()
                        .any(|option| matches!(option.code, 0xc2 | 0xc9))
            }) {
                return Err("Special pseudo-header handling required".into());
            }

            let protocol = chain.upper_protocol;

            let offset = chain.upper_offset;

            if protocol == 59 {
                if offset != packet.len() {
                    return Err("Unexpected data after No Next Header".into());
                }

                return Ok(packet);
            }

            let addresses = packet[8..40].to_vec();

            transport(
                true,
                &addresses,
                protocol,
                &mut packet[offset..],
                udp_policy,
            )?;
        }

        _ => {
            return Err("Input must start with an IP header".into());
        }
    }

    Ok(packet)
}
