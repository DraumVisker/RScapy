use crate::error::{Error, Result};

/// Configurable resource limits for packet processing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceLimits {
    pub max_packet_size: usize,
    pub max_payload_size: usize,
    pub max_layers: usize,
    pub max_fields: usize,
    pub max_recursion_depth: usize,
    pub max_collection_items: usize,
    pub max_capture_packets: usize,
    pub max_capture_bytes: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_packet_size: 16 * 1024 * 1024,
            max_payload_size: 16 * 1024 * 1024,
            max_layers: 128,
            max_fields: 4096,
            max_recursion_depth: 64,
            max_collection_items: 65_536,
            max_capture_packets: 100_000,
            max_capture_bytes: 256 * 1024 * 1024,
        }
    }
}

impl ResourceLimits {
    pub fn validate(&self) -> Result<()> {
        let limits = [
            ("packet_size", self.max_packet_size),
            ("payload_size", self.max_payload_size),
            ("layers", self.max_layers),
            ("fields", self.max_fields),
            ("recursion_depth", self.max_recursion_depth),
            ("collection_items", self.max_collection_items),
            ("capture_packets", self.max_capture_packets),
            ("capture_bytes", self.max_capture_bytes),
        ];

        for (resource, value) in limits {
            if value == 0 {
                return Err(Error::InvalidConfiguration {
                    reason: format!("{resource} limit cannot be zero"),
                });
            }
        }

        if self.max_payload_size > self.max_packet_size {
            return Err(Error::InvalidConfiguration {
                reason: "payload limit exceeds packet limit".into(),
            });
        }

        Ok(())
    }

    fn check(resource: &str, actual: usize, limit: usize) -> Result<()> {
        if actual > limit {
            return Err(Error::ResourceLimitExceeded {
                resource: resource.into(),
                limit,
                actual,
            });
        }

        Ok(())
    }

    pub fn check_packet_size(&self, size: usize) -> Result<()> {
        Self::check("packet_size", size, self.max_packet_size)
    }

    pub fn check_payload_size(&self, size: usize) -> Result<()> {
        Self::check("payload_size", size, self.max_payload_size)
    }

    pub fn check_layers(&self, count: usize) -> Result<()> {
        Self::check("layers", count, self.max_layers)
    }

    pub fn check_fields(&self, count: usize) -> Result<()> {
        Self::check("fields", count, self.max_fields)
    }

    pub fn check_recursion_depth(&self, depth: usize) -> Result<()> {
        Self::check("recursion_depth", depth, self.max_recursion_depth)
    }

    pub fn check_collection_items(&self, count: usize) -> Result<()> {
        Self::check("collection_items", count, self.max_collection_items)
    }

    pub fn check_capture_packets(&self, count: usize) -> Result<()> {
        Self::check("capture_packets", count, self.max_capture_packets)
    }

    pub fn check_capture_bytes(&self, size: usize) -> Result<()> {
        Self::check("capture_bytes", size, self.max_capture_bytes)
    }
}
