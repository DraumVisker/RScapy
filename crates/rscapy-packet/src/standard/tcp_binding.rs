use rscapy_core::types::{DecodeMode, ProtocolId};

use crate::{layer::Layer, payload::Packet, resources};

use super::catalog::Catalog;

#[derive(Debug, Clone)]
pub struct TcpBinding {
    pub protocol: ProtocolId,

    pub source: Option<u16>,

    pub destination: Option<u16>,
}

#[derive(Default)]
pub struct TcpBindings {
    rules: Vec<TcpBinding>,
}

impl TcpBindings {
    pub fn bind(&mut self, catalog: &Catalog, rule: TcpBinding) -> Result<(), String> {
        if rule.source.is_none() && rule.destination.is_none() {
            return Err("A TCP port is required".into());
        }

        if !catalog.registry.contains(&rule.protocol) {
            return Err("Unknown protocol".into());
        }

        if self.rules.len() >= 4096 {
            return Err("TCP binding limit exceeded".into());
        }

        self.rules.push(rule);

        Ok(())
    }

    pub fn promote_complete_segment(
        &self,
        catalog: &Catalog,
        packet: &mut Packet,
        source: u16,
        destination: u16,
    ) -> Result<bool, String> {
        if packet.payload.is_empty() {
            return Ok(false);
        }

        let Some(last) = packet.layers.last() else {
            return Ok(false);
        };

        if last.protocol.as_str() != "tcp" {
            return Ok(false);
        }

        let offset = last
            .offset
            .checked_add(last.length)
            .ok_or("Offset overflow")?;

        for rule in &self.rules {
            if !rule.source.is_none_or(|port| port == source)
                || !rule.destination.is_none_or(|port| port == destination)
            {
                continue;
            }

            let protocol = catalog
                .registry
                .get(&rule.protocol)
                .map_err(|error| error.to_string())?;

            let Ok(decoded) = protocol.decode(&packet.payload, DecodeMode::Strict, &catalog.limits)
            else {
                continue;
            };

            if decoded.consumed != packet.payload.len() || decoded.next.is_some() {
                continue;
            }

            let original = std::mem::take(&mut packet.payload);

            packet.layers.push(Layer {
                protocol: rule.protocol.clone(),

                fields: decoded.fields,

                offset,

                length: decoded.consumed,
            });

            if let Err(error) = resources::validate(packet, &catalog.limits) {
                packet.layers.pop();

                packet.payload = original;

                return Err(error.to_string());
            }

            return Ok(true);
        }

        Ok(false)
    }
}
