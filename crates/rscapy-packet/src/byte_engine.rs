use std::{error::Error, fmt, ops::Range};

pub const MAX_PACKET_BYTES: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteEditError {
    InvalidRange,
    PacketTooLarge,
    EmptyPacket,
}

impl fmt::Display for ByteEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRange => f.write_str("Invalid packet byte range"),
            Self::PacketTooLarge => f.write_str("Packet exceeds byte limit"),
            Self::EmptyPacket => f.write_str("Packet cannot be empty"),
        }
    }
}

impl Error for ByteEditError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteEdit {
    pub offset: usize,
    pub remove: usize,
    pub replacement: Vec<u8>,
}

impl ByteEdit {
    pub fn insert(offset: usize, bytes: Vec<u8>) -> Self {
        Self {
            offset,
            remove: 0,
            replacement: bytes,
        }
    }

    pub fn remove(offset: usize, length: usize) -> Self {
        Self {
            offset,
            remove: length,
            replacement: Vec::new(),
        }
    }

    pub fn replace(offset: usize, length: usize, bytes: Vec<u8>) -> Self {
        Self {
            offset,
            remove: length,
            replacement: bytes,
        }
    }

    fn range(&self, length: usize) -> Result<Range<usize>, ByteEditError> {
        let end = self
            .offset
            .checked_add(self.remove)
            .ok_or(ByteEditError::InvalidRange)?;

        if end > length {
            return Err(ByteEditError::InvalidRange);
        }

        Ok(self.offset..end)
    }

    pub fn apply(&self, original: &[u8]) -> Result<Vec<u8>, ByteEditError> {
        let range = self.range(original.len())?;

        let length = original
            .len()
            .checked_sub(self.remove)
            .and_then(|length| length.checked_add(self.replacement.len()))
            .ok_or(ByteEditError::PacketTooLarge)?;

        if length == 0 {
            return Err(ByteEditError::EmptyPacket);
        }

        if length > MAX_PACKET_BYTES {
            return Err(ByteEditError::PacketTooLarge);
        }

        let mut output = Vec::with_capacity(length);

        output.extend_from_slice(&original[..range.start]);

        output.extend_from_slice(&self.replacement);

        output.extend_from_slice(&original[range.end..]);

        Ok(output)
    }
}

pub fn packet_slice(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], ByteEditError> {
    let end = offset
        .checked_add(length)
        .ok_or(ByteEditError::InvalidRange)?;

    bytes.get(offset..end).ok_or(ByteEditError::InvalidRange)
}
