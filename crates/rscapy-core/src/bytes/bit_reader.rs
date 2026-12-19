use crate::error::{Error, Result};
use crate::limits::ResourceLimits;
use crate::types::BitOrder;

/// Bounds-checked, zero-copy bit stream reader.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
    total_bits: usize,
    order: BitOrder,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8], order: BitOrder, limits: &ResourceLimits) -> Result<Self> {
        limits.check_packet_size(data.len())?;

        let total_bits = data.len().checked_mul(8).ok_or(Error::ArithmeticOverflow)?;

        Ok(Self {
            data,
            position: 0,
            total_bits,
            order,
        })
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn remaining_bits(&self) -> usize {
        self.total_bits - self.position
    }

    pub fn is_eof(&self) -> bool {
        self.remaining_bits() == 0
    }

    pub fn is_aligned(&self) -> bool {
        self.position.is_multiple_of(8)
    }

    pub fn checkpoint(&self) -> usize {
        self.position
    }

    pub fn seek(&mut self, position: usize) -> Result<()> {
        if position > self.total_bits {
            return Err(Error::InvalidField {
                field: "bit_position".into(),
                reason: "position exceeds bit stream length".into(),
            });
        }

        self.position = position;

        Ok(())
    }

    pub fn rollback(&mut self, checkpoint: usize) -> Result<()> {
        self.seek(checkpoint)
    }

    fn ensure_available(&self, count: usize) -> Result<()> {
        if count > self.remaining_bits() {
            return Err(Error::InvalidLength {
                expected: count,
                actual: self.remaining_bits(),
            });
        }

        Ok(())
    }

    pub fn peek_bits(&self, count: usize) -> Result<u128> {
        if count > 128 {
            return Err(Error::InvalidField {
                field: "bit_count".into(),
                reason: "cannot read more than 128 bits".into(),
            });
        }

        self.ensure_available(count)?;

        let mut value = 0u128;

        for index in 0..count {
            let position = self.position + index;

            let byte_index = position / 8;
            let bit_index = position % 8;

            match self.order {
                BitOrder::MsbFirst => {
                    let bit = (self.data[byte_index] >> (7 - bit_index)) & 1;

                    value = (value << 1) | u128::from(bit);
                }

                BitOrder::LsbFirst => {
                    let bit = (self.data[byte_index] >> bit_index) & 1;

                    value |= u128::from(bit) << index;
                }
            }
        }

        Ok(value)
    }

    pub fn read_bits(&mut self, count: usize) -> Result<u128> {
        let value = self.peek_bits(count)?;

        self.position += count;

        Ok(value)
    }

    pub fn read_bit(&mut self) -> Result<bool> {
        Ok(self.read_bits(1)? != 0)
    }

    pub fn skip_bits(&mut self, count: usize) -> Result<()> {
        self.ensure_available(count)?;

        self.position += count;

        Ok(())
    }

    pub fn align_to_byte(&mut self) -> Result<usize> {
        let padding = (8 - self.position % 8) % 8;

        self.skip_bits(padding)?;

        Ok(padding)
    }
}
