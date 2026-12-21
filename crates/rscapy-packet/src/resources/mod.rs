use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;

use rscapy_fields::accounting::{FieldBudget, FieldUsage, measure};

use rscapy_fields::value::Fields;

use crate::payload::Packet;

pub fn validate(packet: &Packet, limits: &ResourceLimits) -> Result<FieldUsage> {
    limits.validate()?;
    limits.check_layers(packet.layers.len())?;
    limits.check_payload_size(packet.payload.len())?;

    let mut budget = PacketBudget::default();
    budget.total.bytes = packet.payload.len();
    for layer in &packet.layers {
        budget.add_fields(&layer.fields, limits)?;
    }

    Ok(budget.total)
}

#[derive(Default)]
pub(crate) struct PacketBudget {
    total: FieldUsage,
    collection_items: usize,
}

impl PacketBudget {
    pub(crate) fn add_fields(&mut self, fields: &Fields, limits: &ResourceLimits) -> Result<()> {
        let total = &mut self.total;
        limits.check_fields(
            total
                .nodes
                .checked_add(fields.len())
                .ok_or(Error::ArithmeticOverflow)?,
        )?;

        let budget = FieldBudget {
            max_nodes: limits.max_fields.saturating_sub(total.nodes),

            max_bytes: limits.max_packet_size.saturating_sub(total.bytes),

            max_depth: limits.max_recursion_depth,
        };

        let usage = measure(fields, budget).map_err(|reason| Error::InvalidField {
            field: "resource_budget".into(),
            reason,
        })?;

        // Every non-root node is one sequence element or structure member.
        self.collection_items = self
            .collection_items
            .checked_add(usage.nodes - fields.len())
            .ok_or(Error::ArithmeticOverflow)?;
        limits.check_collection_items(self.collection_items)?;

        total.nodes = total
            .nodes
            .checked_add(usage.nodes)
            .ok_or(Error::ArithmeticOverflow)?;

        total.bytes = total
            .bytes
            .checked_add(usage.bytes)
            .ok_or(Error::ArithmeticOverflow)?;

        total.depth = total.depth.max(usage.depth);
        Ok(())
    }

    pub(crate) fn check_payload(&self, len: usize, limits: &ResourceLimits) -> Result<()> {
        limits.check_payload_size(len)?;
        limits.check_packet_size(
            self.total
                .bytes
                .checked_add(len)
                .ok_or(Error::ArithmeticOverflow)?,
        )
    }
}
