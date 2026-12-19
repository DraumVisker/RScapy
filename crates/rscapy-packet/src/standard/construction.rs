use std::fmt::Write as _;
use std::net::Ipv4Addr;

use rscapy_core::checksum::internet_checksum;

pub fn dns_query(name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    if !name.is_ascii() || name.len() > 254 {
        return Err("Invalid DNS name".into());
    }

    let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    let name = name.strip_suffix(char::from(46)).unwrap_or(name);

    if !name.is_empty() {
        for label in name.split(char::from(46)) {
            if label.is_empty() || label.len() > 63 {
                return Err("Invalid DNS label length".into());
            }

            if !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 45 | 95))
            {
                return Err("Invalid DNS label character".into());
            }

            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
    }

    packet.push(0);

    if packet.len() - 12 > 255 {
        return Err("DNS name exceeds wire limit".into());
    }

    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&[0, 1]);

    Ok(packet)
}

pub fn ipv4_udp(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() > 65507 {
        return Err("Payload exceeds IPv4 UDP limit".into());
    }

    let udp_length = (8 + payload.len()) as u16;
    let total_length = 20 + udp_length;

    let mut udp = Vec::new();

    udp.extend_from_slice(&source_port.to_be_bytes());
    udp.extend_from_slice(&destination_port.to_be_bytes());
    udp.extend_from_slice(&udp_length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    let mut pseudo = Vec::new();

    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_length.to_be_bytes());
    pseudo.extend_from_slice(&udp);

    let checksum = internet_checksum(&pseudo);

    let checksum = if checksum == 0 { 65535 } else { checksum };

    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = vec![0u8; 20];

    packet[0] = 0x45;

    packet[2..4].copy_from_slice(&total_length.to_be_bytes());

    packet[8] = 64;
    packet[9] = 17;

    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());

    let checksum = internet_checksum(&packet);

    packet[10..12].copy_from_slice(&checksum.to_be_bytes());

    packet.extend_from_slice(&udp);

    Ok(packet)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut output = String::new();

    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }

    output
}
