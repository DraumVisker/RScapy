pub fn replace_bytes(
    packet: &[u8],
    offset: usize,
    length: usize,
    replacement: &[u8],
    max_size: usize,
) -> Result<Vec<u8>, String> {
    let end = offset.checked_add(length).ok_or("Range overflow")?;

    if end > packet.len() {
        return Err("Edit exceeds packet boundary".into());
    }

    let size = packet
        .len()
        .checked_sub(length)
        .and_then(|n| n.checked_add(replacement.len()))
        .ok_or("Packet length overflow")?;

    if size > max_size {
        return Err("Packet resource limit exceeded".into());
    }

    let mut result = Vec::with_capacity(size);

    result.extend_from_slice(&packet[..offset]);

    result.extend_from_slice(replacement);

    result.extend_from_slice(&packet[end..]);

    Ok(result)
}

/// Edit a fixed-width field in a complete IP datagram. Capture trailers are
/// retained verbatim and never participate in length or checksum repair.
pub fn edit_unsigned_ip(
    original: &[u8],
    layer: usize,
    field: &str,
    value: u128,
) -> Result<Vec<u8>, String> {
    use rscapy_fields::value::FieldValue;

    use crate::wire::WirePolicy;

    use super::{
        boundary,
        catalog::Catalog,
        normalize::{self, UdpChecksum},
    };

    let (first, truncated) = match original.first().map(|byte| byte >> 4) {
        Some(4) => ("ipv4", "Truncated IPv4 datagram"),
        Some(6) => ("ipv6", "Truncated IPv6 datagram"),
        _ => return Err("Expected IPv4 or IPv6 packet".into()),
    };

    let bounds = boundary::locate(first, original)?.ok_or("Unknown IP datagram boundary")?;
    let trailer = original.get(bounds.declared_end..).ok_or(truncated)?;

    let catalog = Catalog::current()?;
    let mut packet = catalog.decode(first, original)?;

    let target = packet.layers.get(layer).ok_or("Unknown layer index")?;

    if !matches!(target.fields.get(field), Some(FieldValue::Unsigned(_))) {
        return Err("Expected existing unsigned field".into());
    }

    let permitted = matches!(
        (target.protocol.as_str(), field),
        ("ipv4", "ttl")
            | ("ipv4", "id")
            | ("ipv4", "dscp")
            | ("ipv4", "ecn")
            | ("ipv6", "hop_limit")
            | ("ipv6", "traffic_class")
            | ("ipv6", "flow_label")
            | ("tcp", "sport")
            | ("tcp", "dport")
            | ("tcp", "seq")
            | ("tcp", "ack")
            | ("tcp", "window")
            | ("udp", "sport")
            | ("udp", "dport")
    );

    if !permitted {
        return Err("Unsupported structured field".into());
    }

    catalog.set_field(&mut packet, layer, field, FieldValue::Unsigned(value))?;

    let encoded = catalog.encode(&packet, WirePolicy::default())?;

    if encoded.len() != bounds.declared_end {
        return Err("Structured edit changed the IP datagram length".into());
    }
    let mut repaired = normalize::normalize(encoded.bytes(), UdpChecksum::Calculate)?;

    let verified = catalog.decode(first, &repaired)?;

    let actual = verified
        .layers
        .get(layer)
        .and_then(|item| item.fields.get(field));

    if actual != Some(&FieldValue::Unsigned(value)) {
        return Err("Edited value did not survive serialization".into());
    }

    repaired.extend_from_slice(trailer);
    Ok(repaired)
}
