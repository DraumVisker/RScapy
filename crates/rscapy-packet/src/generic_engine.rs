use rscapy_fields::value::{FieldValue, Fields};

use crate::{
    layer::Layer,
    payload::Packet,
    resources,
    standard::{
        boundary,
        catalog::Catalog,
        normalize::{self, UdpChecksum},
    },
    wire::{WireMode, WirePolicy},
};

pub const MAX_DRAFT_LAYERS: usize = 32;
pub const MAX_DRAFT_BYTES: usize = 65535;

#[derive(Debug, Clone, Default)]
pub struct PacketDraft {
    packet: Packet,
}

#[derive(Debug, Clone)]
pub struct DraftResult {
    pub protocol: String,
    pub bytes: Vec<u8>,
}

impl PacketDraft {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn layers(&self) -> &[Layer] {
        &self.packet.layers
    }

    pub fn payload(&self) -> &[u8] {
        &self.packet.payload
    }

    fn validate(packet: &Packet, catalog: &Catalog) -> Result<(), String> {
        if packet.layers.len() > MAX_DRAFT_LAYERS {
            return Err("Draft layer limit exceeded".into());
        }

        if packet.payload.len() > MAX_DRAFT_BYTES {
            return Err("Draft payload limit exceeded".into());
        }

        let usage =
            resources::validate(packet, &catalog.limits).map_err(|error| error.to_string())?;

        if usage.bytes > MAX_DRAFT_BYTES {
            return Err("Draft field storage limit exceeded".into());
        }

        for layer in &packet.layers {
            catalog
                .registry
                .get(&layer.protocol)
                .map_err(|error| error.to_string())?;
        }

        Ok(())
    }

    fn transaction(
        &mut self,
        catalog: &Catalog,
        edit: impl FnOnce(&mut Packet) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut candidate = self.packet.clone();

        edit(&mut candidate)?;

        Self::validate(&candidate, catalog)?;

        self.packet = candidate;

        Ok(())
    }

    pub fn from_wire(catalog: &Catalog, protocol: &str, bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_DRAFT_BYTES {
            return Err("Invalid draft input size".into());
        }

        let id = catalog.resolve_id(protocol).map_err(|e| e.to_string())?;
        if let Some(bounds) = boundary::locate(id.as_str(), bytes)?
            && (bounds.truncated || bounds.trailing_bytes != 0)
        {
            return Err("Draft import requires a complete packet without trailing bytes".into());
        }

        let packet = catalog.decode(protocol, bytes)?;

        if packet.layers.is_empty() {
            return Err("Draft requires recognized layers".into());
        }

        let consumed = packet.layers.iter().try_fold(0usize, |offset, layer| {
            if layer.offset != offset {
                return Err("Noncontiguous decoded layers");
            }

            offset
                .checked_add(layer.length)
                .ok_or("Layer offset overflow")
        })?;

        if consumed.checked_add(packet.payload.len()) != Some(bytes.len()) {
            return Err("Draft import would lose wire bytes".into());
        }

        Self::validate(&packet, catalog)?;

        Ok(Self { packet })
    }

    fn make_layer(catalog: &Catalog, protocol: &str, fields: Fields) -> Result<Layer, String> {
        let metadata = catalog.protocol_metadata(protocol)?;

        for (name, value) in &fields {
            rscapy_registry::schema::validate_edit(&metadata, name, value)?;
        }

        Ok(Layer {
            protocol: metadata.id,
            fields,
            offset: 0,
            length: 0,
        })
    }

    pub fn insert_layer(
        &mut self,
        catalog: &Catalog,
        index: usize,
        protocol: &str,
        fields: Fields,
    ) -> Result<(), String> {
        let layer = Self::make_layer(catalog, protocol, fields)?;

        self.transaction(catalog, |packet| {
            if index > packet.layers.len() {
                return Err("Layer insertion index out of bounds".into());
            }

            packet.layers.insert(index, layer);

            Ok(())
        })
    }

    pub fn push_layer(
        &mut self,
        catalog: &Catalog,
        protocol: &str,
        fields: Fields,
    ) -> Result<(), String> {
        self.insert_layer(catalog, self.packet.layers.len(), protocol, fields)
    }

    pub fn remove_layer(&mut self, catalog: &Catalog, index: usize) -> Result<(), String> {
        self.transaction(catalog, |packet| {
            if index >= packet.layers.len() {
                return Err("Layer removal index out of bounds".into());
            }

            packet.layers.remove(index);

            Ok(())
        })
    }

    pub fn replace_layer(
        &mut self,
        catalog: &Catalog,
        index: usize,
        protocol: &str,
        fields: Fields,
    ) -> Result<(), String> {
        let layer = Self::make_layer(catalog, protocol, fields)?;

        self.transaction(catalog, |packet| {
            let target = packet.layers.get_mut(index).ok_or("Unknown layer index")?;

            *target = layer;

            Ok(())
        })
    }

    pub fn set_field(
        &mut self,
        catalog: &Catalog,
        index: usize,
        name: &str,
        value: FieldValue,
    ) -> Result<(), String> {
        if name.starts_with("_") {
            return Err("Internal field cannot be edited".into());
        }

        self.transaction(catalog, |packet| {
            let target = packet.layers.get_mut(index).ok_or("Unknown layer index")?;

            let metadata = catalog.protocol_metadata(target.protocol.as_str())?;

            rscapy_registry::schema::validate_edit(&metadata, name, &value)?;

            target.fields.insert(name.into(), value);

            Ok(())
        })
    }

    pub fn set_payload(&mut self, catalog: &Catalog, bytes: Vec<u8>) -> Result<(), String> {
        self.transaction(catalog, |packet| {
            packet.payload = bytes;

            Ok(())
        })
    }

    pub fn describe(&self) -> String {
        let mut names = self
            .packet
            .layers
            .iter()
            .map(|layer| layer.protocol.as_str().to_owned())
            .collect::<Vec<_>>();

        if !self.packet.payload.is_empty() {
            names.push(format!("Raw({} bytes)", self.packet.payload.len(),));
        }

        format!(
            "Draft | {} layers | {}",
            self.packet.layers.len(),
            names.join(" / "),
        )
    }

    pub fn build(&self, catalog: &Catalog, policy: WirePolicy) -> Result<DraftResult, String> {
        Self::validate(&self.packet, catalog)?;

        let first = self
            .packet
            .layers
            .first()
            .ok_or("Cannot build an empty draft")?
            .protocol
            .as_str()
            .to_owned();

        let mut packet = self.packet.clone();

        let automatic = policy.mode == WireMode::Automatic;

        let network_offset = if automatic {
            infer_bindings(catalog, &mut packet)?;
            prepare_dependencies(catalog, &mut packet)?
        } else {
            None
        };

        let wire = catalog.encode(&packet, policy)?;

        let mut bytes = wire.into_bytes();

        if let Some(offset) = network_offset {
            let network = bytes.get(offset..).ok_or("Invalid network offset")?;

            let repaired = normalize::normalize(network, UdpChecksum::Calculate)?;

            bytes.truncate(offset);
            bytes.extend_from_slice(&repaired);
        }

        if bytes.is_empty() || bytes.len() > MAX_DRAFT_BYTES {
            return Err("Encoded draft exceeds wire limits".into());
        }

        if automatic {
            let decoded = catalog.decode(&first, &bytes)?;

            let expected = packet
                .layers
                .iter()
                .map(|layer| layer.protocol.as_str())
                .collect::<Vec<_>>();

            let actual = decoded
                .layers
                .iter()
                .map(|layer| layer.protocol.as_str())
                .collect::<Vec<_>>();

            if actual != expected {
                return Err("Encoded layer chain differs from draft".into());
            }

            if decoded.payload != packet.payload {
                return Err("Encoded payload differs from draft".into());
            }
        }

        Ok(DraftResult {
            protocol: first,
            bytes,
        })
    }
}

/// Infer selectors only on the working copy. Explicit selectors disambiguate
/// multiple bindings; never pick an arbitrary value based on registration order.
fn infer_bindings(catalog: &Catalog, packet: &mut Packet) -> Result<(), String> {
    if catalog.bindings.is_empty() {
        return Ok(());
    }
    for index in 1..packet.layers.len() {
        let (parents, children) = packet.layers.split_at_mut(index);
        let parent = &mut parents[index - 1];
        let child = &children[0].protocol;
        let mut candidate = None;
        let mut ambiguous = false;
        let mut matched = false;
        let mut applicable = false;
        for (key, target) in catalog.bindings.iter() {
            if key.parent != parent.protocol || target != child {
                continue;
            }
            applicable = true;
            match parent.fields.get(&key.field) {
                Some(FieldValue::Unsigned(n)) if *n == key.value => {
                    matched = true;
                    break;
                }
                None | Some(FieldValue::Auto) => {
                    ambiguous |= candidate.replace(key).is_some();
                }
                _ => {}
            }
        }
        if !applicable || matched {
            continue;
        }
        if ambiguous {
            return Err(format!(
                "Ambiguous binding: {} -> {child}; specify a selector",
                parent.protocol
            ));
        }
        let key = candidate.ok_or_else(|| {
            format!(
                "Explicit selector conflicts with {} -> {child}",
                parent.protocol
            )
        })?;
        let value = FieldValue::Unsigned(key.value);
        let protocol = catalog
            .registry
            .get(&parent.protocol)
            .map_err(|e| e.to_string())?;
        rscapy_registry::schema::validate_edit(protocol.metadata(), &key.field, &value)?;
        parent.fields.insert(key.field.clone(), value);
    }
    Ok(())
}

fn number(fields: &mut Fields, name: &str, value: u128) {
    fields.insert(name.into(), FieldValue::Unsigned(value));
}

fn auto(fields: &mut Fields, name: &str) {
    fields.insert(name.into(), FieldValue::Auto);
}

fn ethertype(protocol: &str) -> Option<u128> {
    match protocol {
        "ipv4" => Some(0x0800),
        "ipv6" => Some(0x86dd),
        "arp" => Some(0x0806),
        "rarp" => Some(0x8035),
        "vlan" => Some(0x8100),
        _ => None,
    }
}

fn next_header(protocol: &str) -> Option<u128> {
    match protocol {
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmp" => Some(1),
        "icmpv6" => Some(58),
        "ipv6_hop" => Some(0),
        "ipv6_destination" => Some(60),
        _ => None,
    }
}

fn prepare_dependencies(catalog: &Catalog, packet: &mut Packet) -> Result<Option<usize>, String> {
    let names = packet
        .layers
        .iter()
        .map(|layer| layer.protocol.as_str().to_owned())
        .collect::<Vec<_>>();

    let mut network_offset = None;
    let mut prefix = 0usize;

    for (index, layer) in packet.layers.iter_mut().enumerate() {
        let next = names.get(index + 1).map(String::as_str);

        match layer.protocol.as_str() {
            "ethernet" | "vlan" => {
                if network_offset.is_some() {
                    return Err("Unexpected link layer after network layer".into());
                }

                if layer.protocol.as_str() == "ethernet" && index != 0 {
                    return Err("Ethernet must be the outermost layer".into());
                }

                // A validated explicit selector takes precedence over default EtherTypes.
                let selected = catalog.bindings.iter().find_map(|(key, child)| {
                    (key.parent == layer.protocol
                        && key.field == "ethertype"
                        && Some(child.as_str()) == next
                        && layer.fields.get("ethertype") == Some(&FieldValue::Unsigned(key.value)))
                    .then_some(key.value)
                });
                let value = selected
                    .or_else(|| next.and_then(ethertype))
                    .ok_or("Unsupported Ethernet or VLAN child")?;

                number(&mut layer.fields, "ethertype", value);

                prefix += if layer.protocol.as_str() == "ethernet" {
                    14
                } else {
                    4
                };
            }

            "ipv4" => {
                if network_offset.is_some() {
                    return Err("Automatic nested IP is unsupported".into());
                }

                let value = match next {
                    Some("udp") => 17,
                    Some("tcp") => 6,
                    Some("icmp") => 1,
                    _ => return Err("Unsupported automatic IPv4 child".into()),
                };

                network_offset = Some(prefix);

                number(&mut layer.fields, "protocol", value);

                auto(&mut layer.fields, "length");
                auto(&mut layer.fields, "checksum");
            }

            "ipv6" => {
                if network_offset.is_some() {
                    return Err("Automatic nested IP is unsupported".into());
                }

                let value = next
                    .and_then(next_header)
                    .ok_or("Unsupported automatic IPv6 child")?;

                if value == 1 {
                    return Err("Use ICMPv6 with IPv6".into());
                }

                network_offset = Some(prefix);

                number(&mut layer.fields, "next_header", value);

                auto(&mut layer.fields, "payload_length");
            }

            "ipv6_hop" | "ipv6_destination" => {
                let value = next
                    .and_then(next_header)
                    .ok_or("Unsupported IPv6 extension child")?;

                number(&mut layer.fields, "next_header", value);
            }

            "udp" => {
                auto(&mut layer.fields, "length");

                if network_offset.is_some() {
                    number(&mut layer.fields, "checksum", 0);
                }
            }

            "tcp" | "icmp" | "icmpv6" if network_offset.is_some() => {
                number(&mut layer.fields, "checksum", 0);
            }

            _ => {}
        }
    }

    Ok(network_offset)
}
