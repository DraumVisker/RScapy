use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};

use rscapy_registry::binding::LayerBindings;
use rscapy_registry::discovery::ProtocolRegistry;

use crate::payload::Packet;
use crate::pipeline::PacketPipeline;

use crate::wire::{WirePacket, WirePolicy};

pub struct CheckedPipeline<'a> {
    pipeline: PacketPipeline<'a>,
}

impl<'a> CheckedPipeline<'a> {
    pub fn new(
        registry: &'a ProtocolRegistry,
        bindings: &'a LayerBindings,
        limits: &'a ResourceLimits,
    ) -> Self {
        Self {
            pipeline: PacketPipeline::new(registry, bindings, limits),
        }
    }

    pub fn decode(&self, first: ProtocolId, data: &[u8], mode: DecodeMode) -> Result<Packet> {
        // The pipeline accounts each decoded layer before following its child.
        self.pipeline.decode(first, data, mode)
    }

    pub fn encode(&self, packet: &Packet, policy: WirePolicy) -> Result<WirePacket> {
        self.pipeline.encode(packet, policy)
    }

    pub fn raw(&self, data: &[u8]) -> Result<WirePacket> {
        self.pipeline.encode_raw(data)
    }
}
