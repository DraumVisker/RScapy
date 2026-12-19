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
