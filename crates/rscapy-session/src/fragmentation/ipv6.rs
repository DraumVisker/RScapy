use super::MAX_PACKETS;

const BASE: usize = 40;
const FRAGMENT: usize = 8;

fn options(mut bytes: &[u8]) -> Result<(), String> {
    while let Some(&kind) = bytes.first() {
        let length = match kind {
            0 => 1,
            0xc2 => return Err("IPv6 Jumbo Payload option not supported".into()),
            _ => 2 + usize::from(*bytes.get(1).ok_or("Missing IPv6 option length")?),
        };
        bytes = bytes.get(length..).ok_or("IPv6 option exceeds header")?;
    }
    Ok(())
}

struct Chain {
    link: usize,
    split: usize,
    header_end: usize,
}

fn chain(data: &[u8]) -> Result<Chain, String> {
    if data.len() < BASE
        || data[0] >> 4 != 6
        || BASE + usize::from(u16::from_be_bytes([data[4], data[5]])) != data.len()
    {
        return Err("Expected an exact IPv6 datagram".into());
    }
    let mut link = 6;
    let mut split = BASE;
    let mut pos = BASE;
    let mut next = data[link];
    let mut routed = false;
    let mut destination = false;
    while matches!(next, 0 | 43 | 60) {
        let rest = &data[pos..];
        let len = (usize::from(*rest.get(1).ok_or("Short IPv6 extension")?) + 1) * 8;
        let header = rest.get(..len).ok_or("Truncated IPv6 extension")?;
        match next {
            0 if pos == BASE => options(&header[2..])?,
            60 if !destination => {
                options(&header[2..])?;
                destination = true;
            }
            43 if !routed => {
                if header[3] != 0 {
                    return Err("Active IPv6 routing is unsupported".into());
                }
                routed = true;
                destination = false;
            }
            _ => return Err("Invalid IPv6 extension order or repetition".into()),
        }
        // RFC 8200 §4.5: include everything through Routing, otherwise only Hop-by-Hop.
        if next != 60 {
            link = pos;
            split = pos + len;
        }
        next = header[0];
        pos += len;
    }
    let upper = &data[pos..];
    let length = match next {
        17 if upper.len() >= 8
            && usize::from(u16::from_be_bytes([upper[4], upper[5]])) == upper.len() =>
        {
            8
        }
        6 if upper.len() >= 20 => {
            let len = usize::from(upper[12] >> 4) * 4;
            if !(20..=upper.len()).contains(&len) {
                return Err("Invalid TCP data offset".into());
            }
            len
        }
        58 if upper.len() >= 8 && matches!(upper[0], 128 | 129) && upper[1] == 0 => 8,
        59 if upper.is_empty() => 0,
        44 => return Err("Cannot split an existing IPv6 fragment".into()),
        _ => return Err("Malformed or unsupported IPv6 upper-layer header".into()),
    };
    Ok(Chain {
        link,
        split,
        header_end: pos + length,
    })
}

/// Split an exact IPv6 datagram offline. `mtu` includes IPv6 but not link headers.
/// Preserve transport bytes and return fitting datagrams without an atomic fragment.
pub fn fragment_ipv6(data: &[u8], mtu: usize, identification: u32) -> Result<Vec<Vec<u8>>, String> {
    if !(BASE + FRAGMENT + 8..=BASE + u16::MAX as usize).contains(&mtu) {
        return Err("Invalid IPv6 fragment size".into());
    }
    let Chain {
        link,
        split,
        header_end,
    } = chain(data)?;
    if data.len() <= mtu {
        return Ok(vec![data.to_vec()]);
    }
    let capacity = mtu
        .checked_sub(split + FRAGMENT)
        .ok_or("IPv6 headers exceed MTU")?;
    let stride = capacity / 8 * 8;
    if stride == 0 || split + stride < header_end {
        return Err("First fragment cannot contain the complete IPv6 header chain".into());
    }
    let body = &data[split..];
    // Only non-final fragments must be aligned; use all available final space.
    let count = (body.len() - capacity).div_ceil(stride) + 1;
    if count > MAX_PACKETS {
        return Err("IPv6 fragment count limit exceeded".into());
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let offset = i * stride;
        let more = i + 1 < count;
        let end = if more { offset + stride } else { body.len() };
        let payload = &body[offset..end];
        let length = u16::try_from(split - BASE + FRAGMENT + payload.len())
            .map_err(|_| "IPv6 length overflow")?;
        let flags = u16::try_from(offset).map_err(|_| "IPv6 offset overflow")? | u16::from(more);
        let mut bytes = Vec::with_capacity(BASE + usize::from(length));
        bytes.extend_from_slice(&data[..split]);
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        bytes[link] = 44;
        bytes.extend_from_slice(&[data[link], 0]);
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(&identification.to_be_bytes());
        bytes.extend_from_slice(payload);
        out.push(bytes);
    }
    Ok(out)
}
