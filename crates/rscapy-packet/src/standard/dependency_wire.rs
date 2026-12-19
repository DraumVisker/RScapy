use std::collections::BTreeSet;

use super::dependency::FieldState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireField {
    pub name: String,
    pub bit_offset: usize,
    pub bit_width: u8,
}

pub fn apply(original: &[u8], state: &FieldState, fields: &[WireField]) -> Result<Vec<u8>, String> {
    if original.len() > 16 * 1024 * 1024 || fields.len() > 256 {
        return Err("Wire application limit exceeded".into());
    }

    let total_bits = original.len().checked_mul(8).ok_or("Wire size overflow")?;

    let mut occupied = BTreeSet::new();

    for field in fields {
        if !(1..=128).contains(&field.bit_width) {
            return Err("Invalid wire field width".into());
        }

        let end = field
            .bit_offset
            .checked_add(usize::from(field.bit_width))
            .ok_or("Wire field offset overflow")?;

        if end > total_bits {
            return Err("Wire field outside packet".into());
        }

        let value = state.value(&field.name)?;

        if field.bit_width < 128 && value >= (1u128 << field.bit_width) {
            return Err("Wire field value overflow".into());
        }

        for position in field.bit_offset..end {
            if !occupied.insert(position) {
                return Err("Overlapping wire fields".into());
            }
        }
    }

    let mut output = original.to_vec();

    for field in fields {
        let value = state.value(&field.name)?;
        let width = usize::from(field.bit_width);

        for index in 0..width {
            let position = field.bit_offset + index;

            let shift = width - index - 1;

            let bit = (value >> shift) & 1;

            let mask = 1u8 << (7 - position % 8);

            let byte = &mut output[position / 8];

            if bit == 0 {
                *byte &= !mask;
            } else {
                *byte |= mask;
            }
        }
    }

    Ok(output)
}
