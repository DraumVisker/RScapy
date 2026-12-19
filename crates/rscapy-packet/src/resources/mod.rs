use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;

use rscapy_fields::accounting::{FieldBudget, FieldUsage, measure};

use crate::payload::Packet;

pub fn validate(packet: &Packet, limits: &ResourceLimits) -> Result<FieldUsage> {
    limits.validate()?;
    limits.check_layers(packet.layers.len())?;
    limits.check_payload_size(packet.payload.len())?;

    let mut total = FieldUsage {
        bytes: packet.payload.len(),
        ..FieldUsage::default()
    };

    for layer in &packet.layers {
        let budget = FieldBudget {
            max_nodes: limits.max_fields.saturating_sub(total.nodes),

            max_bytes: limits.max_packet_size.saturating_sub(total.bytes),

            max_depth: limits.max_recursion_depth,
        };

        let usage = measure(&layer.fields, budget).map_err(|reason| Error::InvalidField {
            field: "resource_budget".into(),
            reason,
        })?;

        total.nodes = total
            .nodes
            .checked_add(usage.nodes)
            .ok_or(Error::ArithmeticOverflow)?;

        total.bytes = total
            .bytes
            .checked_add(usage.bytes)
            .ok_or(Error::ArithmeticOverflow)?;

        total.depth = total.depth.max(usage.depth);
    }

    limits.check_fields(total.nodes)?;
    limits.check_packet_size(total.bytes)?;

    Ok(total)
}
