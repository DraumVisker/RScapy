use rscapy_core::limits::ResourceLimits;
use rscapy_registry::discovery::ProtocolRegistry;

#[derive(Default)]
pub struct Engine {
    pub registry: ProtocolRegistry,
    pub limits: ResourceLimits,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }
}
