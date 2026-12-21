use std::collections::{BTreeMap, btree_map::Entry};

use rscapy_core::error::{Error, Result};
use rscapy_core::types::ProtocolId;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingKey {
    pub parent: ProtocolId,
    pub field: String,
    pub value: u128,
}

#[derive(Debug, Clone, Default)]
pub struct LayerBindings {
    bindings: BTreeMap<BindingKey, ProtocolId>,
}

impl LayerBindings {
    pub fn bind(&mut self, key: BindingKey, protocol: ProtocolId) -> Option<ProtocolId> {
        self.bindings.insert(key, protocol)
    }

    /// Inserts a binding only if the key is vacant, even when the target is identical.
    pub fn try_bind(&mut self, key: BindingKey, protocol: ProtocolId) -> Result<()> {
        match self.bindings.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(protocol);
                Ok(())
            }
            Entry::Occupied(entry) => Err(Error::InvalidConfiguration {
                reason: format!(
                    "duplicate layer binding: {:?} already bound to {}",
                    entry.key(),
                    entry.get()
                ),
            }),
        }
    }

    pub fn resolve(&self, key: &BindingKey) -> Option<&ProtocolId> {
        self.bindings.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BindingKey, &ProtocolId)> {
        self.bindings.iter()
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}
