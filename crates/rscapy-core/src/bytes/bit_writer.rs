use crate::error::{Error, Result};
use crate::limits::ResourceLimits;
use crate::types::BitOrder;

/// Bounds-checked binary bit stream writer.
#[derive(Debug, Clone)]
pub struct BitWriter {
    data: Vec<u8>,
    position: usize,
    max_size: usize,
    order: BitOrder,
}

impl BitWriter {
    pub fn new(order: BitOrder, limits: &ResourceLimits) -> Self {
        Self {
            data: Vec::new(),
            position: 0,
            max_size: limits.max_packet_size,
            order,
        }
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn bit_len(&self) -> usize {
        self.position
    }

    pub fn byte_len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.position == 0
    }

    pub fn is_aligned(&self) -> bool {
        self.position.is_multiple_of(8)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn clear(&mut self) {
        self.data.clear();
        self.position = 0;
    }

    pub fn write_bits(&mut self, value: u128, count: usize) -> Result<()> {
        if count > 128 {
            return Err(Error::InvalidField {
                field: "bit_count".into(),
                reason: "cannot write more than 128 bits".into(),
            });
        }

        if count < 128 && value >= (1u128 << count) {
            return Err(Error::InvalidField {
                field: "bit_value".into(),
                reason: "value does not fit requested bit width".into(),
            });
        }

        let new_position = self
            .position
            .checked_add(count)
            .ok_or(Error::ArithmeticOverflow)?;

        let required_bytes = new_position.div_ceil(8);

        if required_bytes > self.max_size {
            return Err(Error::ResourceLimitExceeded {
                resource: "packet_size".into(),
                limit: self.max_size,
                actual: required_bytes,
            });
        }

        let additional = required_bytes.saturating_sub(self.data.len());

        self.data
            .try_reserve(additional)
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;

        self.data.resize(required_bytes, 0);

        for index in 0..count {
            let position = self.position + index;

            let byte_index = position / 8;
            let bit_index = position % 8;

            let (source_shift, target_shift) = match self.order {
                BitOrder::MsbFirst => (count - 1 - index, 7 - bit_index),

                BitOrder::LsbFirst => (index, bit_index),
            };

            let bit = ((value >> source_shift) & 1) as u8;

            self.data[byte_index] |= bit << target_shift;
        }

        self.position = new_position;

        Ok(())
    }

    pub fn write_bit(&mut self, value: bool) -> Result<()> {
        self.write_bits(u128::from(value), 1)
    }

    pub fn align_to_byte(&mut self) -> Result<usize> {
        let padding = (8 - self.position % 8) % 8;

        self.write_bits(0, padding)?;

        Ok(padding)
    }
}
