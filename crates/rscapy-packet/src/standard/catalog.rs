use rscapy_core::{
    limits::ResourceLimits,
    types::{DecodeMode, ProtocolId},
};

use rscapy_fields::value::FieldValue;

use rscapy_registry::{binding::LayerBindings, discovery::ProtocolRegistry, protocol::Protocol};

use crate::{
    checked::CheckedPipeline,
    layer::Layer,
    payload::Packet,
    resources,
    wire::{WirePacket, WirePolicy},
};

use super::{application, boundary, extension_protocol, ipv6_extensions, unified};

#[derive(Debug, Clone)]
pub struct UdpBinding {
    pub protocol: ProtocolId,

    pub source: Option<u16>,

    pub destination: Option<u16>,
}

impl UdpBinding {
    fn matches(&self, source: u16, destination: u16) -> bool {
        self.source.is_none_or(|p| p == source) && self.destination.is_none_or(|p| p == destination)
    }
}

pub struct Catalog {
    pub registry: ProtocolRegistry,

    pub bindings: LayerBindings,

    pub limits: ResourceLimits,

    udp_bindings: Vec<UdpBinding>,
}

impl Catalog {
    pub fn standard() -> Result<Self, String> {
        Ok(Self {
            registry: unified::registry()?,

            bindings: LayerBindings::default(),

            limits: ResourceLimits::default(),

            udp_bindings: Vec::new(),
        })
    }

    pub fn register(&mut self, protocol: impl Protocol + 'static) -> Result<(), String> {
        self.registry
            .register(protocol)
            .map_err(|error| error.to_string())
    }

    pub fn protocol_metadata(
        &self,
        name: &str,
    ) -> Result<rscapy_core::metadata::ProtocolMetadata, String> {
        let id = ProtocolId::new(name).map_err(|failure| failure.to_string())?;

        self.registry
            .get(&id)
            .map(|protocol| protocol.metadata().clone())
            .map_err(|failure| failure.to_string())
    }

    pub fn bind_udp(&mut self, binding: UdpBinding) -> Result<(), String> {
        if binding.source.is_none() && binding.destination.is_none() {
            return Err("At least one UDP port must be specified".into());
        }

        if !self.registry.contains(&binding.protocol) {
            return Err("Protocol must be registered before binding".into());
        }

        if self.udp_bindings.len() >= 4096 {
            return Err("UDP binding limit exceeded".into());
        }

        self.udp_bindings.push(binding);

        Ok(())
    }

    pub fn decode(&self, first: &str, bytes: &[u8]) -> Result<Packet, String> {
        let id = ProtocolId::new(first).map_err(|error| error.to_string())?;

        let end = boundary::locate(first, bytes)?.map_or(bytes.len(), |b| b.captured_end);

        let data = &bytes[..end];

        let pipeline = CheckedPipeline::new(&self.registry, &self.bindings, &self.limits);

        let mut packet = pipeline
            .decode(id, data, DecodeMode::Permissive)
            .map_err(|error| error.to_string())?;

        self.extend_ipv6(&mut packet, data)?;

        self.extend_udp(&mut packet, data)?;

        resources::validate(&packet, &self.limits).map_err(|error| error.to_string())?;

        Ok(packet)
    }

    fn extend_ipv6(&self, packet: &mut Packet, bytes: &[u8]) -> Result<(), String> {
        let Some(last) = packet.layers.last() else {
            return Ok(());
        };

        if last.protocol.as_str() != "ipv6" {
            return Ok(());
        }

        let offset = last.offset;

        let ipv6 = bytes.get(offset..).ok_or("Invalid IPv6 offset")?;

        let Some(next) = ipv6.get(6).copied() else {
            return Ok(());
        };

        if !matches!(next, 0 | 43 | 44 | 60) {
            return Ok(());
        }

        let chain = ipv6_extensions::parse(ipv6)?;

        for header in &chain.headers {
            let id = ProtocolId::new(extension_protocol::id(header.kind))
                .map_err(|error| error.to_string())?;

            let protocol = self.registry.get(&id).map_err(|error| error.to_string())?;

            let end = header.offset + header.length;

            let decoded = protocol
                .decode(
                    &ipv6[header.offset..end],
                    DecodeMode::Permissive,
                    &self.limits,
                )
                .map_err(|error| error.to_string())?;

            packet.layers.push(Layer {
                protocol: id,

                fields: decoded.fields,

                offset: offset + header.offset,

                length: decoded.consumed,
            });
        }

        let start = chain.upper_offset;

        let upper = &ipv6[start..chain.packet_end];

        packet.payload = upper.to_vec();

        if chain.requires_reassembly || upper.is_empty() {
            return Ok(());
        }

        let name = match chain.upper_protocol {
            6 => "tcp",

            17 => "udp",

            58 => "icmpv6",

            _ => return Ok(()),
        };

        let id = ProtocolId::new(name).map_err(|error| error.to_string())?;

        let pipeline = CheckedPipeline::new(&self.registry, &self.bindings, &self.limits);

        let decoded = pipeline
            .decode(id, upper, DecodeMode::Permissive)
            .map_err(|error| error.to_string())?;

        for mut layer in decoded.layers {
            layer.offset += offset + start;

            packet.layers.push(layer);
        }

        packet.payload = decoded.payload;

        Ok(())
    }

    fn extend_udp(&self, packet: &mut Packet, bytes: &[u8]) -> Result<(), String> {
        let Some(last) = packet.layers.last() else {
            return Ok(());
        };

        if last.protocol.as_str() != "udp" {
            return Ok(());
        }

        let offset = last.offset;

        let datagram = bytes.get(offset..).ok_or("Invalid UDP offset")?;

        if datagram.len() < 8 {
            return Ok(());
        }

        let declared = usize::from(u16::from_be_bytes([datagram[4], datagram[5]]));

        if declared != datagram.len() || packet.payload.len() != declared - 8 {
            return Ok(());
        }

        let source = u16::from_be_bytes([datagram[0], datagram[1]]);

        let destination = u16::from_be_bytes([datagram[2], datagram[3]]);

        let mut candidates = Vec::new();

        if let Some(name) = application::select(datagram) {
            candidates.push(ProtocolId::new(name).map_err(|error| error.to_string())?);
        }

        for binding in &self.udp_bindings {
            if binding.matches(source, destination) {
                candidates.push(binding.protocol.clone());
            }
        }

        for id in candidates {
            let protocol = self.registry.get(&id).map_err(|error| error.to_string())?;

            let Ok(decoded) = protocol.decode(&datagram[8..], DecodeMode::Permissive, &self.limits)
            else {
                continue;
            };

            if decoded.consumed != packet.payload.len() || decoded.consumed == 0 {
                continue;
            }

            packet.layers.push(Layer {
                protocol: id,

                fields: decoded.fields,

                offset: offset + 8,

                length: decoded.consumed,
            });

            packet.payload.clear();

            break;
        }

        Ok(())
    }

    pub fn encode(&self, packet: &Packet, policy: WirePolicy) -> Result<WirePacket, String> {
        CheckedPipeline::new(&self.registry, &self.bindings, &self.limits)
            .encode(packet, policy)
            .map_err(|error| error.to_string())
    }

    pub fn set_field(
        &self,
        packet: &mut Packet,
        layer: usize,
        name: &str,
        value: FieldValue,
    ) -> Result<(), String> {
        if name.starts_with("_") {
            return Err("Internal fields cannot be edited here".into());
        }

        let target = packet.layers.get_mut(layer).ok_or("Unknown layer index")?;

        if !target.fields.contains_key(name) {
            return Err("Unknown field".into());
        }

        let old = target.fields.insert(name.into(), value);

        if let Err(error) = resources::validate(packet, &self.limits) {
            if let Some(previous) = old {
                packet.layers[layer].fields.insert(name.into(), previous);
            }

            return Err(error.to_string());
        }

        Ok(())
    }

    pub fn replace_payload(&self, packet: &mut Packet, payload: Vec<u8>) -> Result<(), String> {
        let old = std::mem::replace(&mut packet.payload, payload);

        if let Err(error) = resources::validate(packet, &self.limits) {
            packet.payload = old;

            return Err(error.to_string());
        }

        Ok(())
    }
}
