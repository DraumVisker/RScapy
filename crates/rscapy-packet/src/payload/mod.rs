use crate::layer::Layer;

#[derive(Debug, Clone, Default)]
pub struct Packet {
    pub layers: Vec<Layer>,
    pub payload: Vec<u8>,
}
