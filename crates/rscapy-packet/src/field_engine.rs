use rscapy_fields::value::{FieldValue, Fields};

use crate::{
    layer::Layer,
    standard::{manipulation, unified},
};

#[derive(Debug, Clone, PartialEq)]
pub struct LayerSnapshot {
    pub protocol: String,
    pub index: usize,
    pub offset: usize,
    pub length: usize,
    pub fields: Fields,
}

impl LayerSnapshot {
    pub(crate) fn from_layer(layer: &Layer, index: usize) -> Self {
        let fields = layer
            .fields
            .iter()
            .filter(|(name, _)| !name.starts_with("_"))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();

        Self {
            protocol: layer.protocol.as_str().into(),
            index,
            offset: layer.offset,
            length: layer.length,
            fields,
        }
    }

    pub fn field(&self, name: &str) -> Result<&FieldValue, String> {
        crate::layer::public_field(&self.protocol, &self.fields, name)
            .ok_or_else(|| "Unknown public field".into())
    }
}

pub fn inspect_layer(protocol: &str, bytes: &[u8], index: usize) -> Result<LayerSnapshot, String> {
    let decoded = unified::decode(protocol, bytes)?;

    decoded
        .layer_at(index)
        .ok_or_else(|| "Unknown layer index".into())
}

pub fn find_layer(
    protocol: &str,
    bytes: &[u8],
    name: &str,
    occurrence: usize,
) -> Result<LayerSnapshot, String> {
    find_optional_layer(protocol, bytes, name, occurrence)?
        .ok_or_else(|| "Protocol occurrence not found".into())
}

/// Distinguish an absent layer from an invalid packet when projecting a collection.
pub fn find_optional_layer(
    protocol: &str,
    bytes: &[u8],
    name: &str,
    occurrence: usize,
) -> Result<Option<LayerSnapshot>, String> {
    let decoded = unified::decode(protocol, bytes)?;

    Ok(decoded.getlayer_nth(name, occurrence))
}

pub fn read_field(
    protocol: &str,
    bytes: &[u8],
    index: usize,
    name: &str,
) -> Result<FieldValue, String> {
    let layer = inspect_layer(protocol, bytes, index)?;

    layer.field(name).cloned()
}

pub fn layer_bytes(protocol: &str, bytes: &[u8], index: usize) -> Result<Vec<u8>, String> {
    let layer = inspect_layer(protocol, bytes, index)?;

    let end = layer
        .offset
        .checked_add(layer.length)
        .ok_or("Layer range overflow")?;

    bytes
        .get(layer.offset..end)
        .map(|data| data.to_vec())
        .ok_or_else(|| "Layer exceeds packet boundary".into())
}

pub fn edit_field(
    protocol: &str,
    bytes: &[u8],
    index: usize,
    name: &str,
    value: FieldValue,
) -> Result<Vec<u8>, String> {
    if !matches!(protocol, "ipv4" | "ipv6") {
        return Err("Structured editing currently requires raw IP".into());
    }

    let expected_version = if protocol == "ipv4" { 4 } else { 6 };

    if bytes.first().map(|byte| byte >> 4) != Some(expected_version) {
        return Err("Packet protocol mismatch".into());
    }

    let old = read_field(protocol, bytes, index, name)?;

    match (old, value) {
        (FieldValue::Unsigned(_), FieldValue::Unsigned(value)) => {
            manipulation::edit_unsigned_ip(bytes, index, name, value)
        }

        _ => Err("Structured editing of this field type is not supported yet".into()),
    }
}
