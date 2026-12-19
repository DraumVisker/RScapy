use crate::value::{FieldValue, Fields};

#[derive(Debug, Clone)]
pub enum FieldConstraint {
    Unsigned { bits: u8 },
    Signed { bits: u8 },
    Bytes { min: usize, max: usize },
    Text { max: usize },
    Boolean,
    Sequence { max_items: usize },
    Structure,
    Any,
}

#[derive(Debug, Clone)]
pub struct FieldSpec {
    pub name: String,
    pub constraint: FieldConstraint,
    pub required: bool,
    pub allow_auto: bool,
}

impl FieldSpec {
    pub fn validate(&self, value: Option<&FieldValue>) -> Result<(), String> {
        let Some(value) = value else {
            return if self.required {
                Err(format!("Missing field: {}", self.name))
            } else {
                Ok(())
            };
        };

        if matches!(value, FieldValue::Auto) {
            return if self.allow_auto {
                Ok(())
            } else {
                Err(format!("Automatic value not allowed: {}", self.name,))
            };
        }

        let valid = match (&self.constraint, value) {
            (FieldConstraint::Unsigned { bits }, FieldValue::Unsigned(number)) => match bits {
                128 => true,
                1..=127 => *number < (1u128 << bits),
                _ => false,
            },

            (FieldConstraint::Signed { bits }, FieldValue::Signed(number)) => match bits {
                128 => true,
                1..=127 => {
                    let boundary = 1i128 << (bits - 1);

                    *number >= -boundary && *number < boundary
                }

                _ => false,
            },

            (FieldConstraint::Bytes { min, max }, FieldValue::Bytes(bytes)) => {
                bytes.len() >= *min && bytes.len() <= *max
            }

            (FieldConstraint::Text { max }, FieldValue::Text(text)) => text.len() <= *max,

            (FieldConstraint::Boolean, FieldValue::Boolean(_)) => true,

            (FieldConstraint::Sequence { max_items }, FieldValue::Sequence(values)) => {
                values.len() <= *max_items
            }

            (FieldConstraint::Structure, FieldValue::Structure(_)) => true,

            (FieldConstraint::Any, _) => true,

            _ => false,
        };

        if valid {
            Ok(())
        } else {
            Err(format!("Invalid field: {}", self.name))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FieldSchema {
    pub fields: Vec<FieldSpec>,
    pub allow_unknown: bool,
}

impl FieldSchema {
    pub fn validate(&self, fields: &Fields) -> Result<(), String> {
        for spec in &self.fields {
            spec.validate(fields.get(&spec.name))?;
        }

        if !self.allow_unknown {
            for name in fields.keys() {
                if !self.fields.iter().any(|spec| &spec.name == name) {
                    return Err(format!("Unknown field: {name}"));
                }
            }
        }

        Ok(())
    }
}
