use rscapy_core::{
    error::{Error, Result as CoreResult},
    limits::ResourceLimits,
    types::{DecodeMode, ProtocolId},
};
use std::collections::BTreeMap;

use rscapy_fields::value::FieldValue;

use rscapy_registry::{
    binding::{BindingKey, LayerBindings},
    context::{DecodeContext, ParentLayer},
    discovery::ProtocolRegistry,
    protocol::Protocol,
    schema::validate_edit,
};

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

#[derive(Clone)]
pub struct Catalog {
    pub registry: ProtocolRegistry,

    pub bindings: LayerBindings,

    pub limits: ResourceLimits,

    udp_bindings: Vec<UdpBinding>,
    aliases: BTreeMap<ProtocolId, ProtocolId>,
    link_types: rscapy_core::linktype::CaptureLinkTypes,
    dependencies: BTreeMap<ProtocolId, super::dependency::DependencyGraph>,
}

impl Catalog {
    pub fn standard() -> Result<Self, String> {
        Ok(Self {
            registry: unified::standard_registry()?,

            bindings: LayerBindings::default(),

            limits: ResourceLimits::default(),

            udp_bindings: Vec::new(),
            aliases: BTreeMap::new(),
            link_types: Default::default(),
            dependencies: BTreeMap::new(),
        })
    }

    pub fn resolve_id(&self, name: &str) -> rscapy_core::error::Result<ProtocolId> {
        let id = ProtocolId::new(name)?;
        if let Some(target) = self.aliases.get(&id) {
            return Ok(target.clone());
        }
        ProtocolId::new(crate::payload::standard_id(id.as_str()))
    }

    fn check_name(&self, id: &ProtocolId) -> Result<(), String> {
        if id.as_str() == "raw"
            || self.aliases.contains_key(id)
            || crate::payload::standard_id(id.as_str()) != id.as_str()
        {
            return Err(format!("Reserved protocol name: {id}"));
        }
        Ok(())
    }

    /// Explicit aliases only; canonical names and standard shortcuts are excluded.
    pub fn aliases(&self) -> impl Iterator<Item = (&ProtocolId, &ProtocolId)> {
        self.aliases.iter()
    }

    /// Application probes in dispatch order after the standard candidates.
    pub fn udp_bindings(&self) -> &[UdpBinding] {
        &self.udp_bindings
    }

    pub fn register_alias(&mut self, alias: &str, target: &str) -> Result<(), String> {
        let id = ProtocolId::new(alias).map_err(|e| e.to_string())?;
        self.check_name(&id)?;
        if self.registry.contains(&id) {
            return Err(format!("Alias conflicts with registered protocol: {id}"));
        }
        let target = self.protocol_metadata(target)?.id;
        self.aliases.insert(id, target);
        Ok(())
    }

    pub fn bind_link_type(&mut self, link: i32, target: &str) -> Result<(), String> {
        let target = self.protocol_metadata(target)?.id;
        self.link_types.bind(link, target)
    }

    /// Use the same registered capture roots for reading and exporting files.
    pub fn link_types(&self) -> &rscapy_core::linktype::CaptureLinkTypes {
        &self.link_types
    }

    pub fn capture_protocol(&self, link: i32, bytes: &[u8]) -> Result<&str, String> {
        self.link_types.resolve(link, bytes)
    }

    pub(crate) fn validate_configuration(&self) -> Result<(), String> {
        self.limits.validate().map_err(|e| e.to_string())?;
        for protocol in self.registry.list() {
            self.check_name(&protocol.id)?;
        }
        for target in self
            .aliases
            .values()
            .chain(self.link_types.targets())
            .chain(self.udp_bindings.iter().map(|b| &b.protocol))
        {
            self.registry.get(target).map_err(|e| e.to_string())?;
        }
        for (id, graph) in &self.dependencies {
            graph.validate_for(&self.protocol_metadata(id.as_str())?)?;
        }
        for (key, target) in self.bindings.iter() {
            self.validate_binding(key, target)?;
        }
        Ok(())
    }

    fn validate_binding(&self, key: &BindingKey, child: &ProtocolId) -> Result<(), String> {
        let parent = self.registry.get(&key.parent).map_err(|e| e.to_string())?;
        self.registry.get(child).map_err(|e| e.to_string())?;
        validate_edit(
            parent.metadata(),
            &key.field,
            &FieldValue::Unsigned(key.value),
        )
    }

    /// Register a checked selector for both decoding and automatic draft construction.
    pub fn bind_layer(
        &mut self,
        parent: &str,
        field: &str,
        value: u128,
        child: &str,
    ) -> Result<(), String> {
        let key = BindingKey {
            parent: self.resolve_id(parent).map_err(|e| e.to_string())?,
            field: field.into(),
            value,
        };
        let child = self.resolve_id(child).map_err(|e| e.to_string())?;
        self.validate_binding(&key, &child)?;
        self.bindings
            .try_bind(key, child)
            .map_err(|e| e.to_string())
    }

    pub fn register(&mut self, protocol: impl Protocol + 'static) -> Result<(), String> {
        self.try_register(protocol)
            .map_err(|error| error.to_string())
    }

    /// Register a codec atomically, retaining configuration errors for SDK users.
    pub fn try_register(&mut self, protocol: impl Protocol + 'static) -> CoreResult<()> {
        self.check_name(&protocol.metadata().id)
            .map_err(|reason| Error::InvalidConfiguration { reason })?;
        self.registry.register(protocol)
    }

    pub fn protocol_metadata(
        &self,
        name: &str,
    ) -> Result<rscapy_core::metadata::ProtocolMetadata, String> {
        let id = self
            .resolve_id(name)
            .map_err(|failure| failure.to_string())?;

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

        if self.udp_bindings.iter().any(|b| {
            b.source == binding.source
                && b.destination == binding.destination
                && b.protocol == binding.protocol
        }) {
            return Err("Duplicate UDP binding".into());
        }
        if self.udp_bindings.len() >= 4096 {
            return Err("UDP binding limit exceeded".into());
        }

        self.udp_bindings.push(binding);

        Ok(())
    }

    pub fn decode(&self, first: &str, bytes: &[u8]) -> Result<Packet, String> {
        self.try_decode(first, bytes).map_err(|err| err.to_string())
    }

    /// Decode using this catalog's aliases and application bindings. Unrecognized
    /// application data remains payload; resource or configuration errors propagate.
    pub fn try_decode(&self, first: &str, bytes: &[u8]) -> CoreResult<Packet> {
        self.limits.validate()?;
        self.limits.check_packet_size(bytes.len())?;
        let id = self.resolve_id(first)?;
        self.registry.get(&id)?;
        let end = boundary::locate(id.as_str(), bytes)
            .map_err(|reason| Error::MalformedPacket { offset: 0, reason })?
            .map_or(bytes.len(), |b| b.captured_end);

        let data = &bytes[..end];

        let pipeline = CheckedPipeline::new(&self.registry, &self.bindings, &self.limits);

        let mut packet = pipeline.decode(id, data, DecodeMode::Permissive)?;
        let initial_layers = packet.layers.len();

        self.extend_ipv6(&mut packet, data)?;

        self.extend_udp(&mut packet, data)?;

        if packet.layers.len() != initial_layers {
            resources::validate(&packet, &self.limits)?;
        }

        Ok(packet)
    }

    fn extend_ipv6(&self, packet: &mut Packet, bytes: &[u8]) -> CoreResult<()> {
        let Some(last) = packet.layers.last() else {
            return Ok(());
        };

        if last.protocol.as_str() != "ipv6" {
            return Ok(());
        }

        let offset = last.offset;

        let ipv6 = bytes.get(offset..).ok_or_else(|| Error::MalformedPacket {
            offset,
            reason: "Invalid IPv6 offset".into(),
        })?;

        let Some(next) = ipv6.get(6).copied() else {
            return Ok(());
        };

        if !matches!(next, 0 | 43 | 44 | 60) {
            return Ok(());
        }

        let chain = ipv6_extensions::parse(ipv6)
            .map_err(|reason| Error::MalformedPacket { offset, reason })?;
        self.limits.check_layers(
            packet
                .layers
                .len()
                .checked_add(chain.headers.len())
                .ok_or(Error::ArithmeticOverflow)?,
        )?;

        for header in &chain.headers {
            let id = ProtocolId::new(extension_protocol::id(header.kind))?;
            let protocol = self.registry.get(&id)?;

            let end = header.offset + header.length;

            let decoded = protocol.decode(
                &ipv6[header.offset..end],
                DecodeMode::Permissive,
                &self.limits,
            )?;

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

        crate::pipeline::PacketPipeline::new(&self.registry, &self.bindings, &self.limits)
            .decode_into(
                packet,
                ProtocolId::new(name)?,
                upper,
                offset + start,
                DecodeMode::Permissive,
            )
    }

    fn extend_udp(&self, packet: &mut Packet, bytes: &[u8]) -> CoreResult<()> {
        let Some(last) = packet.layers.last() else {
            return Ok(());
        };

        if last.protocol.as_str() != "udp" {
            return Ok(());
        }

        let offset = last.offset;

        let datagram = bytes.get(offset..).ok_or_else(|| Error::MalformedPacket {
            offset,
            reason: "Invalid UDP offset".into(),
        })?;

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
            candidates.push(ProtocolId::new(name)?);
        }

        for binding in &self.udp_bindings {
            if binding.matches(source, destination) {
                candidates.push(binding.protocol.clone());
            }
        }

        if candidates.is_empty() || packet.payload.is_empty() {
            return Ok(());
        }
        self.limits.check_layers(packet.layers.len() + 1)?;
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
            offset: offset + 8,
            mode: DecodeMode::Permissive,
            limits: &self.limits,
        };
        for id in candidates {
            let protocol = self.registry.get(&id)?;
            let decoded = match protocol.decode_with_context(&datagram[8..], &context) {
                Ok(decoded) => decoded,
                Err(
                    Error::UnexpectedEof { .. }
                    | Error::InvalidField { .. }
                    | Error::InvalidLength { .. }
                    | Error::InvalidChecksum { .. }
                    | Error::MalformedPacket { .. }
                    | Error::UnknownProtocol { .. }
                    | Error::UnsupportedProtocol { .. }
                    | Error::UnsupportedOperation { .. },
                ) => continue,
                Err(error) => return Err(error),
            };

            if decoded.consumed != packet.payload.len()
                || decoded.consumed == 0
                || protocol.trailer_len(&decoded.fields) != 0
            {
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

    /// Number of automatic computations installed for a canonical protocol ID.
    pub fn dependency_count(&self, id: &ProtocolId) -> usize {
        self.dependencies.get(id).map_or(0, |graph| graph.len())
    }

    /// Attach one graph of unsigned field rules to a protocol. The computation
    /// receives the encoded child and payload; explicit numbers take precedence.
    pub fn register_dependencies(
        &mut self,
        protocol: &str,
        graph: super::dependency::DependencyGraph,
    ) -> Result<(), String> {
        let metadata = self.protocol_metadata(protocol)?;
        if graph.is_empty() || self.dependencies.contains_key(&metadata.id) {
            return Err(format!(
                "Empty or duplicate dependency graph: {}",
                metadata.id
            ));
        }
        graph.validate_for(&metadata)?;
        self.dependencies.insert(metadata.id, graph);
        Ok(())
    }

    pub fn encode(&self, packet: &Packet, policy: WirePolicy) -> Result<WirePacket, String> {
        self.try_encode(packet, policy)
            .map_err(|error| error.to_string())
    }

    /// Encode with the same dependency rules as `encode`, preserving typed failures.
    pub fn try_encode(&self, packet: &Packet, policy: WirePolicy) -> CoreResult<WirePacket> {
        if self.dependencies.is_empty() || policy.mode != crate::wire::WireMode::Automatic {
            return CheckedPipeline::new(&self.registry, &self.bindings, &self.limits)
                .encode(packet, policy);
        }
        crate::pipeline::PacketPipeline::new(&self.registry, &self.bindings, &self.limits)
            .encode_resolved(
                packet,
                policy,
                Some(&|layer, payload| {
                    self.dependencies
                        .get(&layer.protocol)
                        .map(|graph| graph.resolve_fields(&layer.fields, payload))
                        .transpose()
                        .map_err(|reason| rscapy_core::error::Error::InvalidField {
                            field: layer.protocol.to_string(),
                            reason,
                        })
                }),
            )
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

        let protocol = self
            .registry
            .get(&target.protocol)
            .map_err(|e| e.to_string())?;
        validate_edit(protocol.metadata(), name, &value)?;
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
