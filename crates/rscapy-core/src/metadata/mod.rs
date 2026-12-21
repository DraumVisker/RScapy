use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::types::ProtocolId;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldKind {
    Unsigned,
    Signed,
    Boolean,
    Bytes,
    Text,
    Address,
    Flags,
    Enumeration,
    Sequence,
    Structure,
    Custom(String),
}

#[derive(Debug, Clone)]
pub struct FieldMetadata {
    pub name: String,
    pub description: String,
    pub kind: FieldKind,
    pub bit_width: Option<usize>,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub struct ProtocolMetadata {
    pub id: ProtocolId,
    pub name: String,
    pub description: String,
    pub fields: Vec<FieldMetadata>,
    pub references: Vec<String>,
}

impl ProtocolMetadata {
    pub fn validate(&self) -> Result<()> {
        let id = &self.id;
        if self.name.trim().is_empty() {
            return Err(Error::InvalidConfiguration {
                reason: format!("protocol {id}: empty display name"),
            });
        }
        if self.name.chars().any(char::is_control) {
            return Err(Error::InvalidConfiguration {
                reason: format!("protocol {id}: control character in display name"),
            });
        }

        let mut names = BTreeSet::new();
        for field in &self.fields {
            let name = field.name.as_str();
            if name.trim().is_empty() {
                return Err(Error::InvalidConfiguration {
                    reason: format!("protocol {id}: empty field name"),
                });
            }
            if name.chars().any(char::is_control) {
                return Err(Error::InvalidConfiguration {
                    reason: format!("protocol {id}: control character in field name"),
                });
            }
            if !names.insert(name) {
                return Err(Error::InvalidConfiguration {
                    reason: format!("protocol {id}: duplicate field name: {name}"),
                });
            }

            if let Some(width) = field.bit_width {
                let valid = match field.kind {
                    FieldKind::Boolean => width == 1,
                    FieldKind::Unsigned
                    | FieldKind::Signed
                    | FieldKind::Flags
                    | FieldKind::Enumeration => (1..=128).contains(&width),
                    _ => width > 0,
                };
                if !valid {
                    return Err(Error::InvalidConfiguration {
                        reason: format!(
                            "protocol {id}: invalid bit width {width} for field {name}"
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}
