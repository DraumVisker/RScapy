use crate::endian;
use crate::error::{Error, Result};
use crate::limits::ResourceLimits;
use crate::types::ByteOrder;

#[derive(Debug, Clone)]
pub struct ByteReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> ByteReader<'a> {
    pub fn new(data: &'a [u8], limits: &ResourceLimits) -> Result<Self> {
        limits.check_packet_size(data.len())?;

        Ok(Self { data, position: 0 })
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    pub fn is_eof(&self) -> bool {
        self.remaining() == 0
    }

    pub fn checkpoint(&self) -> usize {
        self.position
    }

    pub fn seek(&mut self, position: usize) -> Result<()> {
        if position > self.data.len() {
            return Err(Error::InvalidField {
                field: "position".into(),
                reason: "position exceeds buffer length".into(),
            });
        }

        self.position = position;

        Ok(())
    }

    pub fn rollback(&mut self, checkpoint: usize) -> Result<()> {
        self.seek(checkpoint)
    }

    pub fn peek(&self, length: usize) -> Result<&'a [u8]> {
        if length > self.remaining() {
            return Err(Error::UnexpectedEof {
                offset: self.position,
                expected: length,
                remaining: self.remaining(),
            });
        }

        let end = self.position + length;

        Ok(&self.data[self.position..end])
    }

    pub fn read_bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let bytes = self.peek(length)?;

        self.position += length;

        Ok(bytes)
    }

    pub fn skip(&mut self, length: usize) -> Result<()> {
        self.read_bytes(length)?;

        Ok(())
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.read_bytes(N)?;
        let mut array = [0u8; N];

        array.copy_from_slice(bytes);

        Ok(array)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        let [value] = self.read_array::<1>()?;

        Ok(value)
    }

    pub fn read_u16(&mut self, order: ByteOrder) -> Result<u16> {
        Ok(endian::decode_u16(self.read_array()?, order))
    }

    pub fn read_u32(&mut self, order: ByteOrder) -> Result<u32> {
        Ok(endian::decode_u32(self.read_array()?, order))
    }

    pub fn read_u64(&mut self, order: ByteOrder) -> Result<u64> {
        Ok(endian::decode_u64(self.read_array()?, order))
    }

    pub fn read_u128(&mut self, order: ByteOrder) -> Result<u128> {
        Ok(endian::decode_u128(self.read_array()?, order))
    }

    pub fn sub_reader(&mut self, length: usize) -> Result<ByteReader<'a>> {
        let data = self.read_bytes(length)?;

        Ok(ByteReader { data, position: 0 })
    }

    pub fn remaining_bytes(&self) -> &'a [u8] {
        &self.data[self.position..]
    }
}
