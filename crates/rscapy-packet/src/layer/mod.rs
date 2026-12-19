use rscapy_core::types::ProtocolId;
use rscapy_fields::value::Fields;

#[derive(Debug, Clone)]
pub struct Layer {
    pub protocol: ProtocolId,
    pub fields: Fields,
    pub offset: usize,
    pub length: usize,
}
