#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    pub network_offset: usize,
    pub declared_end: usize,
    pub captured_end: usize,
    pub truncated: bool,
    pub trailing_bytes: usize,
}

pub fn locate(first: &str, bytes: &[u8]) -> Result<Option<Boundary>, String> {
    let mut protocol = first.to_ascii_lowercase();

    let mut offset = 0usize;

    if protocol == "ethernet" {
        if bytes.len() < 14 {
            return Err("Truncated Ethernet header".into());
        }

        let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);

        offset = 14;

        let mut tags = 0;

        while matches!(ethertype, 0x8100 | 0x88a8) {
            tags += 1;

            if tags > 32 {
                return Err("VLAN traversal limit exceeded".into());
            }

            let tag = bytes
                .get(offset..offset + 4)
                .ok_or("Truncated VLAN header")?;

            ethertype = u16::from_be_bytes([tag[2], tag[3]]);

            offset += 4;
        }

        protocol = match ethertype {
            0x0800 => "ipv4".into(),
            0x86dd => "ipv6".into(),
            _ => return Ok(None),
        };
    }

    let data = bytes.get(offset..).ok_or("Invalid packet offset")?;

    let length = match protocol.as_str() {
        "ipv4" => {
            if data.len() < 20 {
                return Err("Truncated IPv4 header".into());
            }

            if data[0] >> 4 != 4 {
                return Err("Invalid IPv4 version".into());
            }

            let header = usize::from(data[0] & 15) * 4;

            if header < 20 || header > data.len() {
                return Err("Invalid IPv4 header length".into());
            }

            let total = usize::from(u16::from_be_bytes([data[2], data[3]]));

            if total < header {
                return Err("Invalid IPv4 total length".into());
            }

            total
        }

        "ipv6" => {
            if data.len() < 40 {
                return Err("Truncated IPv6 header".into());
            }

            if data[0] >> 4 != 6 {
                return Err("Invalid IPv6 version".into());
            }

            let length = usize::from(u16::from_be_bytes([data[4], data[5]]));

            if length == 0 && data[6] != 59 {
                return Ok(None);
            }

            40 + length
        }

        _ => return Ok(None),
    };

    let declared_end = offset.checked_add(length).ok_or("Boundary overflow")?;

    Ok(Some(Boundary {
        network_offset: offset,
        declared_end,
        captured_end: declared_end.min(bytes.len()),
        truncated: declared_end > bytes.len(),
        trailing_bytes: bytes.len().saturating_sub(declared_end),
    }))
}
