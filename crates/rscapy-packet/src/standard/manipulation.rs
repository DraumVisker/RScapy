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
