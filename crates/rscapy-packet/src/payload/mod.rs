mod sprintf;

use crate::{
    analysis::display,
    field_engine::LayerSnapshot,
    layer::Layer,
    standard::{catalog::Catalog, unified},
    wire::WirePolicy,
};
use rscapy_fields::value::{FieldValue, Fields};

#[derive(Debug, Clone, Default)]
pub struct Packet {
    pub layers: Vec<Layer>,
    pub payload: Vec<u8>,
}

/// Resolve Scapy names to the identifiers used by the standard registry.
pub fn protocol_id(name: &str) -> String {
    if let Some(framework) = crate::standard::framework::Framework::active()
        && let Ok(id) = framework.catalog().resolve_id(name)
    {
        return id.to_string();
    }
    standard_id(name)
}

pub(crate) fn standard_id(name: &str) -> String {
    let normalized = name.to_ascii_lowercase();
    match normalized.as_str() {
        "ip" => "ipv4".into(),
        "ether" => "ethernet".into(),
        "dot1q" | "802.1q" => "vlan".into(),
        "802.11" => "dot11".into(),
        "dot11assoreq" => "dot11assocreq".into(),
        "dot11assoresp" => "dot11assocresp".into(),
        "dot11reassoreq" => "dot11reassocreq".into(),
        "dot11reassoresp" => "dot11reassocresp".into(),
        "dhcp options" => "dhcp".into(),
        "ipv6exthdrhopbyhop" | "ipv6 extension header - hop-by-hop options header" => {
            "ipv6_hop".into()
        }
        "ipv6exthdrrouting" | "ipv6 option header routing" => "ipv6_routing".into(),
        "ipv6exthdrfragment" | "ipv6 extension header - fragmentation header" => {
            "ipv6_fragment".into()
        }
        "ipv6exthdrdestopt" | "ipv6 extension header - destination options header" => {
            "ipv6_destination".into()
        }
        _ => normalized,
    }
}

impl Packet {
    /// Decode with the standard catalog. Use `Catalog::decode` for custom bindings.
    pub fn from_bytes(protocol: &str, bytes: &[u8]) -> Result<Self, String> {
        unified::decode(&protocol_id(protocol), bytes)
    }

    /// Assemble and re-dissect a standard packet for display, without committing
    /// resolved fields or overwriting explicit values in the source packet.
    pub fn show2(&self) -> Result<String, String> {
        let first = self.layers.first().ok_or("No header to assemble")?;
        let wire = Catalog::current()?.encode(self, WirePolicy::default())?;
        let (_, report) = unified::inspect(first.protocol.as_str(), wire.bytes())?;
        Ok(display::details(&report))
    }

    /// The Scapy view includes a nonempty trailing payload as a virtual Raw layer.
    /// The `layers` field remains the original list of decoded headers.
    pub fn layers(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.layers
            .iter()
            .map(|layer| layer.protocol.as_str())
            .chain((!self.payload.is_empty()).then_some("raw"))
    }

    pub fn haslayer(&self, name: &str) -> bool {
        self.layer_index(name, 0).is_some()
    }

    fn layer_index(&self, name: &str, occurrence: usize) -> Option<usize> {
        let id = protocol_id(name);
        self.layers()
            .enumerate()
            .filter(|(_, layer)| *layer == name || *layer == id)
            .nth(occurrence)
            .map(|(index, _)| index)
    }

    /// Return a detached public snapshot. Editing it does not change this packet.
    pub fn layer_at(&self, index: usize) -> Option<LayerSnapshot> {
        if let Some(header) = self.layers.get(index) {
            return Some(LayerSnapshot::from_layer(header, index));
        }
        if index != self.layers.len() || self.payload.is_empty() {
            return None;
        }
        let offset = match self.layers.last() {
            Some(last) => last.offset.checked_add(last.length)?,
            None => 0,
        };
        Some(LayerSnapshot {
            protocol: "raw".into(),
            index,
            offset,
            length: self.payload.len(),
            fields: Fields::from([("load".into(), FieldValue::Bytes(self.payload.clone()))]),
        })
    }

    /// The immediately encapsulated layer, including nonempty trailing Raw bytes.
    pub fn payload_of(&self, index: usize) -> Option<LayerSnapshot> {
        self.layer_at(index.checked_add(1)?)
    }

    /// The enclosing header of a decoded layer or virtual Raw payload.
    pub fn underlayer(&self, index: usize) -> Option<LayerSnapshot> {
        if index > self.layers.len() || (index == self.layers.len() && self.payload.is_empty()) {
            return None;
        }
        self.layer_at(index.checked_sub(1)?)
    }

    pub fn firstlayer(&self) -> Option<LayerSnapshot> {
        self.layer_at(0)
    }

    pub fn lastlayer(&self) -> Option<LayerSnapshot> {
        let index = if self.payload.is_empty() {
            self.layers.len().checked_sub(1)?
        } else {
            self.layers.len()
        };
        self.layer_at(index)
    }

    pub fn getlayer(&self, name: &str) -> Option<LayerSnapshot> {
        self.getlayer_nth(name, 0)
    }

    /// Occurrences are zero-based, matching the existing RScapy field API.
    pub fn getlayer_nth(&self, name: &str, occurrence: usize) -> Option<LayerSnapshot> {
        self.layer_at(self.layer_index(name, occurrence)?)
    }

    /// Search public fields from the outermost header through the payload.
    pub fn getfieldval(&self, name: &str) -> Option<FieldValue> {
        if name.starts_with('_') {
            return None;
        }
        self.layers
            .iter()
            .find_map(|layer| layer.fields.get(name))
            // Preserve existing exact matches before trying aliases (e.g. ICMP.type vs Ether.type).
            .or_else(|| self.layers.iter().find_map(|layer| layer.getfieldval(name)))
            .cloned()
            .or_else(|| {
                (name == "load" && !self.payload.is_empty())
                    .then(|| FieldValue::Bytes(self.payload.clone()))
            })
    }
}
