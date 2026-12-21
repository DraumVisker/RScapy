//! Atomic installation and discovery for compiled-in protocol extensions.
use super::{
    catalog::{Catalog, UdpBinding},
    dependency::DependencyGraph,
};
use rscapy_core::{
    error::{Error, Result},
    metadata::ProtocolMetadata,
    types::ProtocolId,
};
use rscapy_registry::{
    binding::BindingKey,
    protocol::{CodecCapabilities, Protocol},
};

/// One codec and its inbound routing rules. A failed install publishes nothing.
#[must_use]
pub struct ProtocolExtension<P> {
    codec: P,
    aliases: Vec<String>,
    links: Vec<u16>,
    layers: Vec<(String, String, u128)>,
    ports: Vec<(Option<u16>, Option<u16>)>,
    graphs: Vec<DependencyGraph>,
}
impl<P: Protocol> ProtocolExtension<P> {
    pub fn new(codec: P) -> Self {
        Self {
            codec,
            aliases: vec![],
            links: vec![],
            layers: vec![],
            ports: vec![],
            graphs: vec![],
        }
    }
    pub fn alias(mut self, name: impl Into<String>) -> Self {
        self.aliases.push(name.into());
        self
    }
    pub fn link_type(mut self, link: u16) -> Self {
        self.links.push(link);
        self
    }
    /// Select this extension when the parent has the given unsigned field value.
    pub fn layer(
        mut self,
        parent: impl Into<String>,
        field: impl Into<String>,
        value: u128,
    ) -> Self {
        self.layers.push((parent.into(), field.into(), value));
        self
    }
    /// At least one port must be specified. Order matters for overlapping probes.
    pub fn udp(mut self, source: Option<u16>, destination: Option<u16>) -> Self {
        self.ports.push((source, destination));
        self
    }
    /// A protocol may install one nonempty dependency graph.
    pub fn dependencies(mut self, graph: DependencyGraph) -> Self {
        self.graphs.push(graph);
        self
    }
}

/// A point-in-time description. Mappings are explicit catalog rules, not built-in shortcuts.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProtocolInfo {
    pub metadata: ProtocolMetadata,
    pub contract_version: u32,
    pub capabilities: CodecCapabilities,
    pub aliases: Vec<ProtocolId>,
    pub link_types: Vec<u16>,
    pub selectors: Vec<BindingKey>,
    pub udp: Vec<UdpBinding>,
    pub dependency_count: usize,
}
impl ProtocolInfo {
    /// Generate a plain-text reference without invoking the codec on invented data.
    pub fn describe(&self) -> String {
        let meta = &self.metadata;
        let mut lines = vec![
            format!("{} | {}", meta.id, meta.name),
            meta.description.clone(),
        ];
        let label = |v| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "undeclared",
        };
        lines.push(format!(
            "Contract: {} | Encoding: {} | Field spans: {} | Dependency rules: {}",
            self.contract_version,
            label(self.capabilities.encoding),
            label(self.capabilities.field_spans),
            self.dependency_count
        ));
        for alias in &self.aliases {
            lines.push(format!("Alias: {alias}"));
        }
        for link in &self.link_types {
            lines.push(format!("Capture link: {link}"));
        }
        for key in &self.selectors {
            lines.push(format!(
                "Selector: {}.{} = {}",
                key.parent, key.field, key.value
            ));
        }
        let port = |p: Option<u16>| p.map_or_else(|| "*".to_owned(), |p| p.to_string());
        for binding in &self.udp {
            lines.push(format!(
                "UDP: {} -> {}",
                port(binding.source),
                port(binding.destination)
            ));
        }
        lines.push("Fields:".into());
        for field in &meta.fields {
            let bits = field
                .bit_width
                .map_or_else(|| "variable".into(), |bits| bits.to_string());
            lines.push(format!(
                "{} | {:?} | bits: {} | required: {} | {}",
                field.name, field.kind, bits, field.required, field.description
            ));
        }
        for reference in &meta.references {
            lines.push(format!("Reference: {reference}"));
        }
        lines.join("\n")
    }
}

impl Catalog {
    /// Validate a private candidate first. Existing framework snapshots remain unchanged.
    pub fn install<P: Protocol + 'static>(
        &mut self,
        extension: ProtocolExtension<P>,
    ) -> Result<()> {
        let id = extension.codec.metadata().id.clone();
        let mut next = self.clone();
        next.try_register(extension.codec)?;
        let invalid = |reason| Error::InvalidConfiguration { reason };
        for alias in extension.aliases {
            next.register_alias(&alias, id.as_str()).map_err(invalid)?;
        }
        for link in extension.links {
            next.bind_link_type(link.into(), id.as_str())
                .map_err(invalid)?;
        }
        for (parent, field, value) in extension.layers {
            next.bind_layer(&parent, &field, value, id.as_str())
                .map_err(invalid)?;
        }
        for (source, destination) in extension.ports {
            next.bind_udp(UdpBinding {
                protocol: id.clone(),
                source,
                destination,
            })
            .map_err(invalid)?;
        }
        for graph in extension.graphs {
            next.register_dependencies(id.as_str(), graph)
                .map_err(invalid)?;
        }
        next.validate_configuration().map_err(invalid)?;
        *self = next;
        Ok(())
    }

    /// Look up the canonical codec, including mappings added after installation.
    pub fn protocol_info(&self, name: &str) -> Result<ProtocolInfo> {
        let id = self.resolve_id(name)?;
        let codec = self.registry.get(&id)?;
        Ok(ProtocolInfo {
            metadata: codec.metadata().clone(),
            contract_version: codec.contract_version(),
            capabilities: codec.capabilities(),
            aliases: self
                .aliases()
                .filter(|(_, target)| **target == id)
                .map(|(alias, _)| alias.clone())
                .collect(),
            link_types: self
                .link_types()
                .custom()
                .filter(|(_, target)| **target == id)
                .map(|(n, _)| n)
                .collect(),
            selectors: self
                .bindings
                .iter()
                .filter(|(_, child)| **child == id)
                .map(|(key, _)| key.clone())
                .collect(),
            udp: self
                .udp_bindings()
                .iter()
                .filter(|binding| binding.protocol == id)
                .cloned()
                .collect(),
            dependency_count: self.dependency_count(&id),
        })
    }
}
