use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, EncodeMode, ProtocolId};

use rscapy_fields::value::FieldValue;

use rscapy_registry::binding::{BindingKey, LayerBindings};

use rscapy_registry::context::{DecodeContext, EncodeContext, ParentLayer};

use rscapy_registry::discovery::ProtocolRegistry;

use crate::layer::Layer;
use crate::payload::Packet;
use crate::wire::{ValidationPolicy, WireMode, WirePacket, WirePolicy};

pub struct PacketPipeline<'a> {
    registry: &'a ProtocolRegistry,
    bindings: &'a LayerBindings,
    limits: &'a ResourceLimits,
}

impl<'a> PacketPipeline<'a> {
    pub fn new(
        registry: &'a ProtocolRegistry,
        bindings: &'a LayerBindings,
        limits: &'a ResourceLimits,
    ) -> Self {
        Self {
            registry,
            bindings,
            limits,
        }
    }

    pub fn decode(&self, first: ProtocolId, data: &[u8], mode: DecodeMode) -> Result<Packet> {
        self.limits.validate()?;
        self.limits.check_packet_size(data.len())?;

        let mut packet = Packet::default();
        let mut offset = 0usize;
        let mut total_fields = 0usize;
        let mut next = Some(first);

        while let Some(id) = next {
            self.limits.check_layers(packet.layers.len() + 1)?;

            let protocol = match self.registry.get(&id) {
                Ok(protocol) => protocol,

                Err(Error::UnknownProtocol { .. }) if mode == DecodeMode::Permissive => {
                    break;
                }

                Err(error) => return Err(error),
            };

            let parents: Vec<_> = packet
                .layers
                .iter()
                .map(|layer| ParentLayer {
                    protocol: &layer.protocol,
                    fields: &layer.fields,
                })
                .collect();

            let context = DecodeContext {
                parents: &parents,
                mode,
                offset,
                limits: self.limits,
            };

            let remaining = &data[offset..];

            let decoded = protocol.decode_with_context(remaining, &context)?;

            if decoded.consumed == 0 || decoded.consumed > remaining.len() {
                return Err(Error::MalformedPacket {
                    offset,
                    reason: "Invalid consumed length".into(),
                });
            }

            total_fields = total_fields
                .checked_add(decoded.fields.len())
                .ok_or(Error::ArithmeticOverflow)?;

            self.limits.check_fields(total_fields)?;

            next = decoded.next.or_else(|| {
                decoded.fields.iter().find_map(|(name, value)| {
                    let FieldValue::Unsigned(value) = value else {
                        return None;
                    };

                    let key = BindingKey {
                        parent: id.clone(),
                        field: name.clone(),
                        value: *value,
                    };

                    self.bindings.resolve(&key).cloned()
                })
            });

            packet.layers.push(Layer {
                protocol: id,
                fields: decoded.fields,
                offset,
                length: decoded.consumed,
            });

            offset += decoded.consumed;
        }

        self.limits.check_payload_size(data.len() - offset)?;

        packet.payload = data[offset..].to_vec();

        Ok(packet)
    }

    pub fn encode(&self, packet: &Packet, policy: WirePolicy) -> Result<WirePacket> {
        self.limits.validate()?;
        self.limits.check_layers(packet.layers.len())?;
        self.limits.check_payload_size(packet.payload.len())?;

        let mode = match policy.mode {
            WireMode::Automatic => EncodeMode::Automatic,
            WireMode::Manual => EncodeMode::Manual,

            WireMode::Raw => {
                if !packet.layers.is_empty() {
                    return Err(Error::UnsupportedOperation {
                        operation: "Use encode_raw".into(),
                    });
                }

                return self.encode_raw(&packet.payload);
            }
        };

        crate::resources::validate(packet, self.limits)?;

        let mut output = packet.payload.clone();

        for (index, layer) in packet.layers.iter().enumerate().rev() {
            let protocol = self.registry.get(&layer.protocol)?;

            if policy.validation == ValidationPolicy::Strict {
                protocol.validate_fields(&layer.fields)?;
            }

            let parents: Vec<_> = packet.layers[..index]
                .iter()
                .map(|parent| ParentLayer {
                    protocol: &parent.protocol,
                    fields: &parent.fields,
                })
                .collect();

            let context = EncodeContext {
                parents: &parents,
                mode,
                limits: self.limits,
            };

            output = protocol.encode_with_context(&layer.fields, &output, &context)?;

            self.limits.check_packet_size(output.len())?;
        }

        WirePacket::new(output, policy, self.limits)
    }

    pub fn encode_raw(&self, data: &[u8]) -> Result<WirePacket> {
        self.limits.validate()?;
        self.limits.check_packet_size(data.len())?;

        WirePacket::new(data.to_vec(), WirePolicy::raw(), self.limits)
    }
}
