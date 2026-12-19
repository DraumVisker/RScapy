use std::collections::BTreeMap;
use std::sync::Arc;

use rscapy_core::error::{Error, Result};
use rscapy_core::metadata::ProtocolMetadata;
use rscapy_core::types::ProtocolId;

use crate::protocol::Protocol;

#[derive(Default)]
pub struct ProtocolRegistry {
    protocols: BTreeMap<ProtocolId, Arc<dyn Protocol>>,
}

impl ProtocolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, protocol: impl Protocol + 'static) -> Result<()> {
        let id = protocol.metadata().id.clone();

        if self.protocols.contains_key(&id) {
            return Err(Error::InvalidConfiguration {
                reason: format!("duplicate protocol: {id}"),
            });
        }

        self.protocols.insert(id, Arc::new(protocol));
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
