use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rscapy_core::error::{Error, Result};
use rscapy_core::metadata::{FieldKind, ProtocolMetadata};
use rscapy_core::types::ProtocolId;

use crate::protocol::Protocol;

#[derive(Clone, Default)]
pub struct ProtocolRegistry {
    protocols: BTreeMap<ProtocolId, Arc<dyn Protocol>>,
}

impl ProtocolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, protocol: impl Protocol + 'static) -> Result<()> {
        let metadata = protocol.metadata();
        let id = &metadata.id;

        if self.protocols.contains_key(id) {
            return Err(Error::InvalidConfiguration {
                reason: format!("duplicate protocol: {id}"),
            });
        }

        let mut names = BTreeSet::new();
        for field in &metadata.fields {
            let name = field.name.as_str();
            if name.trim().is_empty() {
                return Err(Error::InvalidConfiguration {
                    reason: format!("protocol {id}: empty field name"),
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

        self.protocols.insert(id.clone(), Arc::new(protocol));
        Ok(())
    }

    pub fn get(&self, id: &ProtocolId) -> Result<Arc<dyn Protocol>> {
        self.protocols
            .get(id)
            .cloned()
            .ok_or_else(|| Error::UnknownProtocol {
                protocol: id.to_string(),
            })
    }

    pub fn contains(&self, id: &ProtocolId) -> bool {
        self.protocols.contains_key(id)
    }

    pub fn list(&self) -> Vec<ProtocolMetadata> {
        self.protocols
            .values()
            .map(|protocol| protocol.metadata().clone())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.protocols.len()
    }

    pub fn is_empty(&self) -> bool {
        self.protocols.is_empty()
    }
}
