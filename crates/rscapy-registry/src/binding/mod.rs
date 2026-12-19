use std::collections::BTreeMap;

use rscapy_core::types::ProtocolId;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingKey {
    pub parent: ProtocolId,
    pub field: String,
    pub value: u128,
}

#[derive(Debug, Default)]
pub struct LayerBindings {
    bindings: BTreeMap<BindingKey, ProtocolId>,
}

impl LayerBindings {
    pub fn bind(&mut self, key: BindingKey, protocol: ProtocolId) -> Option<ProtocolId> {
        self.bindings.insert(key, protocol)
    }

    pub fn resolve(&self, key: &BindingKey) -> Option<&ProtocolId> {
        self.bindings.get(key)
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}
