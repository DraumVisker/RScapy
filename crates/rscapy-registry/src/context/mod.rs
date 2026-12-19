use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, EncodeMode, ProtocolId};
use rscapy_fields::value::{FieldValue, Fields};

#[derive(Debug, Clone, Copy)]
pub struct ParentLayer<'a> {
    pub protocol: &'a ProtocolId,
    pub fields: &'a Fields,
}

#[derive(Debug)]
pub struct EncodeContext<'a> {
    pub parents: &'a [ParentLayer<'a>],
    pub mode: EncodeMode,
    pub limits: &'a ResourceLimits,
}

#[derive(Debug)]
pub struct DecodeContext<'a> {
    pub parents: &'a [ParentLayer<'a>],
    pub mode: DecodeMode,
    pub offset: usize,
    pub limits: &'a ResourceLimits,
}

impl<'a> EncodeContext<'a> {
    pub fn parent(&self, id: &ProtocolId) -> Option<&Fields> {
        self.parents
            .iter()
            .rev()
            .find(|layer| layer.protocol == id)
            .map(|layer| layer.fields)
    }

    pub fn parent_field(&self, id: &ProtocolId, name: &str) -> Option<&FieldValue> {
        self.parent(id)?.get(name)
    }
}

impl<'a> DecodeContext<'a> {
    pub fn parent(&self, id: &ProtocolId) -> Option<&Fields> {
        self.parents
            .iter()
            .rev()
            .find(|layer| layer.protocol == id)
            .map(|layer| layer.fields)
    }

    pub fn parent_field(&self, id: &ProtocolId, name: &str) -> Option<&FieldValue> {
        self.parent(id)?.get(name)
    }
}
