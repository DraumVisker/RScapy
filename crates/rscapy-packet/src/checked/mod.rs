use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};

use rscapy_registry::binding::LayerBindings;
use rscapy_registry::discovery::ProtocolRegistry;

use crate::payload::Packet;
use crate::pipeline::PacketPipeline;
use crate::resources;
use crate::wire::{WirePacket, WirePolicy};

pub struct CheckedPipeline<'a> {
    pipeline: PacketPipeline<'a>,
    limits: &'a ResourceLimits,
}

impl<'a> CheckedPipeline<'a> {
    pub fn new(
        registry: &'a ProtocolRegistry,
        bindings: &'a LayerBindings,
        limits: &'a ResourceLimits,
    ) -> Self {
        Self {
            pipeline: PacketPipeline::new(registry, bindings, limits),
            limits,
        }
    }

    pub fn decode(&self, first: ProtocolId, data: &[u8], mode: DecodeMode) -> Result<Packet> {
        let packet = self.pipeline.decode(first, data, mode)?;

        resources::validate(&packet, self.limits)?;

        Ok(packet)
    }

    pub fn encode(&self, packet: &Packet, policy: WirePolicy) -> Result<WirePacket> {
        resources::validate(packet, self.limits)?;

        self.pipeline.encode(packet, policy)
    }

    pub fn raw(&self, data: &[u8]) -> Result<WirePacket> {
        self.pipeline.encode_raw(data)
    }
}
