use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};
use rscapy_registry::discovery::ProtocolRegistry;

use crate::layer::Layer;
use crate::payload::Packet;

pub fn decode(
    registry: &ProtocolRegistry,
    first: ProtocolId,
    data: &[u8],
    mode: DecodeMode,
    limits: &ResourceLimits,
) -> Result<Packet> {
    limits.validate()?;
    limits.check_packet_size(data.len())?;

    let mut packet = Packet::default();
    let mut offset = 0usize;
    let mut next = Some(first);

    while let Some(id) = next {
        limits.check_layers(packet.layers.len() + 1)?;

        let protocol = match registry.get(&id) {
            Ok(protocol) => protocol,
            Err(Error::UnknownProtocol { .. }) if mode == DecodeMode::Permissive => break,
            Err(error) => return Err(error),
        };

        let remaining = &data[offset..];

        let layer = protocol.decode(remaining, mode, limits)?;

        if layer.consumed == 0 || layer.consumed > remaining.len() {
            return Err(Error::MalformedPacket {
                offset,
                reason: "invalid layer length".into(),
            });
        }

        limits.check_fields(layer.fields.len())?;

        packet.layers.push(Layer {
            protocol: id,
            fields: layer.fields,
            offset,
            length: layer.consumed,
        });

        offset += layer.consumed;
        next = layer.next;
    }

    limits.check_payload_size(data.len() - offset)?;

    packet.payload = data[offset..].to_vec();

    Ok(packet)
}
