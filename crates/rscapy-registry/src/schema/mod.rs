//! Validate supplied public values without requiring a complete layer. Encoders
//! remain responsible for defaults, required fields and cross-field constraints.
use rscapy_core::metadata::{FieldKind, ProtocolMetadata};
use rscapy_fields::{
    schema::{FieldConstraint, FieldSpec},
    value::FieldValue,
};

pub fn validate_edit(
    metadata: &ProtocolMetadata,
    name: &str,
    value: &FieldValue,
) -> Result<(), String> {
    if name.starts_with('_') {
        return Err("Internal fields cannot be edited".into());
    }
    let field = metadata
        .fields
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| format!("Unknown field: {}.{name}", metadata.id))?;
    let bits = || u8::try_from(field.bit_width.unwrap_or(128)).unwrap_or(0);
    let constraint = match &field.kind {
        FieldKind::Unsigned | FieldKind::Flags | FieldKind::Enumeration => {
            FieldConstraint::Unsigned { bits: bits() }
        }
        FieldKind::Signed => FieldConstraint::Signed { bits: bits() },
        FieldKind::Boolean => FieldConstraint::Boolean,
        FieldKind::Bytes | FieldKind::Address => {
            let size = field.bit_width.map(|n| n.div_ceil(8));
            FieldConstraint::Bytes {
                min: size.unwrap_or(0),
                max: size.unwrap_or(usize::MAX),
            }
        }
        FieldKind::Text => FieldConstraint::Text {
            max: field.bit_width.map_or(usize::MAX, |n| n / 8),
        },
        FieldKind::Sequence => FieldConstraint::Sequence {
            max_items: usize::MAX,
        },
        FieldKind::Structure => FieldConstraint::Structure,
        _ => FieldConstraint::Any,
    };
    FieldSpec {
        name: format!("{}.{name}", metadata.id),
        constraint,
        required: field.required,
        allow_auto: true,
    }
    .validate(Some(value))
}
