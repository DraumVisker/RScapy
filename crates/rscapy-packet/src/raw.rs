use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    data: Vec<u8>,
    max_size: usize,
}

impl RawPacket {
    pub fn new(data: Vec<u8>, limits: &ResourceLimits) -> Result<Self> {
        limits.check_packet_size(data.len())?;

        Ok(Self {
            data,
            max_size: limits.max_packet_size,
        })
    }

    pub fn from_slice(data: &[u8], limits: &ResourceLimits) -> Result<Self> {
        limits.check_packet_size(data.len())?;

        Self::new(data.to_vec(), limits)
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    fn check_size(&self, size: usize) -> Result<()> {
        if size > self.max_size {
            return Err(Error::ResourceLimitExceeded {
                resource: "packet_size".into(),
                limit: self.max_size,
                actual: size,
            });
        }

        Ok(())
    }

    fn range(&self, offset: usize, length: usize) -> Result<std::ops::Range<usize>> {
        let end = offset
            .checked_add(length)
            .ok_or(Error::ArithmeticOverflow)?;

        if end > self.data.len() {
            return Err(Error::InvalidField {
                field: "offset".into(),
                reason: "byte range outside packet".into(),
            });
        }

        Ok(offset..end)
    }

    pub fn replace(&mut self, offset: usize, bytes: &[u8]) -> Result<()> {
        let range = self.range(offset, bytes.len())?;

        self.data[range].copy_from_slice(bytes);

        Ok(())
    }

    pub fn insert(&mut self, offset: usize, bytes: &[u8]) -> Result<()> {
        self.range(offset, 0)?;

        let size = self
            .data
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::ArithmeticOverflow)?;

        self.check_size(size)?;

        self.data
            .try_reserve(bytes.len())
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;

        let previous = self.data.len();

        self.data.resize(size, 0);

        self.data
            .copy_within(offset..previous, offset + bytes.len());

        self.data[offset..offset + bytes.len()].copy_from_slice(bytes);

        Ok(())
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.insert(self.data.len(), bytes)
    }

    pub fn remove(&mut self, offset: usize, length: usize) -> Result<()> {
        let range = self.range(offset, length)?;

        self.data.copy_within(range.end.., range.start);

        self.data.truncate(self.data.len() - length);

        Ok(())
    }

    pub fn resize(&mut self, length: usize, fill: u8) -> Result<()> {
        self.check_size(length)?;

        let additional = length.saturating_sub(self.data.len());

        self.data
            .try_reserve(additional)
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;

        self.data.resize(length, fill);

        Ok(())
    }

    pub fn xor_byte(&mut self, offset: usize, mask: u8) -> Result<()> {
        let range = self.range(offset, 1)?;

        self.data[range.start] ^= mask;

        Ok(())
    }
}
