use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_registry::discovery::ProtocolRegistry;

use crate::payload::Packet;

pub fn encode(
    registry: &ProtocolRegistry,
    packet: &Packet,
    limits: &ResourceLimits,
) -> Result<Vec<u8>> {
    limits.validate()?;
    limits.check_layers(packet.layers.len())?;
    limits.check_payload_size(packet.payload.len())?;

    let mut output = packet.payload.clone();

    for layer in packet.layers.iter().rev() {
        limits.check_fields(layer.fields.len())?;

        let protocol = registry.get(&layer.protocol)?;

        output = protocol.encode(&layer.fields, &output, limits)?;

        limits.check_packet_size(output.len())?;
    }

    Ok(output)
}
