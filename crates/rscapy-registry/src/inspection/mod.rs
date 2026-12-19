use rscapy_core::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpan {
    pub bit_offset: usize,
    pub bit_length: usize,
}

impl FieldSpan {
    pub fn new(bit_offset: usize, bit_length: usize) -> Result<Self> {
        bit_offset
            .checked_add(bit_length)
            .ok_or(Error::ArithmeticOverflow)?;

        if bit_length == 0 {
            return Err(Error::InvalidField {
                field: "bit_length".into(),
                reason: "Field span cannot be empty".into(),
            });
        }

        Ok(Self {
            bit_offset,
            bit_length,
        })
    }

    pub fn byte_start(&self) -> usize {
        self.bit_offset / 8
    }

    pub fn byte_end(&self) -> Result<usize> {
        let end = self
            .bit_offset
            .checked_add(self.bit_length)
            .ok_or(Error::ArithmeticOverflow)?;

        Ok(end.div_ceil(8))
    }

    pub fn fits(&self, bytes: usize) -> bool {
        self.bit_length != 0 && self.byte_end().is_ok_and(|end| end <= bytes)
    }
}
