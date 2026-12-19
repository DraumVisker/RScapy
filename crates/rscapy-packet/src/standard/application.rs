use super::dns;

pub fn dns_candidate(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    let source = u16::from_be_bytes([data[0], data[1]]);

    let destination = u16::from_be_bytes([data[2], data[3]]);

    if source != 53 && destination != 53 {
        return false;
    }

    let length = usize::from(u16::from_be_bytes([data[4], data[5]]));

    if length != data.len() {
        return false;
    }

    dns::parse(&data[8..]).is_ok()
}
