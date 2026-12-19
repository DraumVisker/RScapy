use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FieldValue {
    Auto,
    Null,
    Unsigned(u128),
    Signed(i128),
    Float(f64),
    Boolean(bool),
    Bytes(Vec<u8>),
    Text(String),
    Sequence(Vec<FieldValue>),
    Structure(BTreeMap<String, FieldValue>),
}

pub type Fields = BTreeMap<String, FieldValue>;
