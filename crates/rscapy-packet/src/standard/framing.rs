#[derive(Debug)]
pub struct LengthPrefixedFramer {
    buffer: Vec<u8>,
    max_message: usize,
    max_buffer: usize,
}

impl LengthPrefixedFramer {
    pub fn new(max_message: usize, max_buffer: usize) -> Result<Self, String> {
        if max_message == 0
            || max_message > 65535
            || max_buffer < max_message + 2
            || max_buffer > 1024 * 1024
        {
            return Err("Invalid framing limits".into());
        }

        Ok(Self {
            buffer: Vec::new(),
            max_message,
            max_buffer,
        })
    }

    pub fn pending(&self) -> usize {
        self.buffer.len()
    }

    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let total = self
            .buffer
            .len()
            .checked_add(data.len())
            .ok_or("Framing capacity overflow")?;

        if total > self.max_buffer {
            return Err("Framing buffer limit exceeded".into());
        }

        let mut candidate = self.buffer.clone();

        candidate.extend_from_slice(data);

        let mut position = 0usize;
        let mut messages = Vec::new();

        while candidate.len() - position >= 2 {
            let length = usize::from(u16::from_be_bytes([
                candidate[position],
                candidate[position + 1],
            ]));

            if length == 0 || length > self.max_message {
                return Err("Invalid framed message length".into());
            }

            let end = position
                .checked_add(2 + length)
                .ok_or("Frame length overflow")?;

            if end > candidate.len() {
                break;
            }

            messages.push(candidate[position + 2..end].to_vec());

            position = end;
        }

        self.buffer = candidate[position..].to_vec();

        Ok(messages)
    }
}

pub fn decode_complete(
    catalog: &super::catalog::Catalog,
    protocol: &str,
    message: &[u8],
) -> Result<crate::payload::Packet, String> {
    let packet = catalog.decode(protocol, message)?;

    if packet.layers.is_empty() || !packet.payload.is_empty() {
        return Err("Application message not completely decoded".into());
    }

    Ok(packet)
}
