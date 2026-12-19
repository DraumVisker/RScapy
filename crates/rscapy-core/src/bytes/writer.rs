use crate::endian;
use crate::error::{Error, Result};
use crate::limits::ResourceLimits;
use crate::types::ByteOrder;

#[derive(Debug, Clone)]
pub struct ByteWriter {
    data: Vec<u8>,
    max_size: usize,
}

impl ByteWriter {
    pub fn new(limits: &ResourceLimits) -> Self {
        Self {
            data: Vec::new(),
            max_size: limits.max_packet_size,
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn position(&self) -> usize {
        self.data.len()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn clear(&mut self) {
        self.data.clear();
    }

    fn ensure_capacity(&self, additional: usize) -> Result<()> {
        let total = self
            .data
            .len()
            .checked_add(additional)
            .ok_or(Error::ArithmeticOverflow)?;

        if total > self.max_size {
            return Err(Error::ResourceLimitExceeded {
                resource: "packet_size".into(),
                limit: self.max_size,
                actual: total,
            });
        }

        Ok(())
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.ensure_capacity(bytes.len())?;

        self.data
            .try_reserve(bytes.len())
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;

        self.data.extend_from_slice(bytes);

        Ok(())
    }

    pub fn write_u8(&mut self, value: u8) -> Result<()> {
        self.write_bytes(&[value])
    }

    pub fn write_u16(&mut self, value: u16, order: ByteOrder) -> Result<()> {
        self.write_bytes(&endian::encode_u16(value, order))
    }

    pub fn write_u32(&mut self, value: u32, order: ByteOrder) -> Result<()> {
        self.write_bytes(&endian::encode_u32(value, order))
    }

    pub fn write_u64(&mut self, value: u64, order: ByteOrder) -> Result<()> {
        self.write_bytes(&endian::encode_u64(value, order))
    }

    pub fn write_u128(&mut self, value: u128, order: ByteOrder) -> Result<()> {
        self.write_bytes(&endian::encode_u128(value, order))
    }

    pub fn patch(&mut self, offset: usize, bytes: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(bytes.len())
            .ok_or(Error::ArithmeticOverflow)?;

        let destination = self
            .data
            .get_mut(offset..end)
            .ok_or_else(|| Error::InvalidField {
                field: "patch_range".into(),
                reason: "patch exceeds buffer length".into(),
            })?;

        destination.copy_from_slice(bytes);

        Ok(())
    }

    pub fn truncate(&mut self, length: usize) -> Result<()> {
        if length > self.data.len() {
            return Err(Error::InvalidLength {
                expected: self.data.len(),
                actual: length,
            });
        }

        self.data.truncate(length);

        Ok(())
    }
}
