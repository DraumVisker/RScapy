use crate::value::{FieldValue, Fields};

pub fn unsigned(
    fields: &Fields,
    name: &str,
    automatic: impl FnOnce() -> u128,
) -> Result<u128, String> {
    match fields.get(name) {
        None | Some(FieldValue::Auto) => Ok(automatic()),
        Some(FieldValue::Unsigned(value)) => Ok(*value),
        _ => Err(format!("Invalid unsigned field: {name}")),
    }
}

pub fn signed(
    fields: &Fields,
    name: &str,
    automatic: impl FnOnce() -> i128,
) -> Result<i128, String> {
    match fields.get(name) {
        None | Some(FieldValue::Auto) => Ok(automatic()),
        Some(FieldValue::Signed(value)) => Ok(*value),
        _ => Err(format!("Invalid signed field: {name}")),
    }
}

pub fn bytes(
    fields: &Fields,
    name: &str,
    automatic: impl FnOnce() -> Vec<u8>,
) -> Result<Vec<u8>, String> {
    match fields.get(name) {
        None | Some(FieldValue::Auto) => Ok(automatic()),
        Some(FieldValue::Bytes(value)) => Ok(value.clone()),
        _ => Err(format!("Invalid binary field: {name}")),
    }
}

pub fn is_explicit(fields: &Fields, name: &str) -> bool {
    fields
        .get(name)
        .is_some_and(|value| !matches!(value, FieldValue::Auto))
}
