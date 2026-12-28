use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_registry::discovery::ProtocolRegistry;
use rscapy_registry::inspection::FieldSpan;

use crate::payload::Packet;
use crate::resources;

use super::advisor;
use super::model::{AnalysisReport, Finding, InspectedField, InspectedLayer, Severity};

pub fn inspect(
    packet: &Packet,
    captured_length: usize,
    registry: &ProtocolRegistry,
    limits: &ResourceLimits,
) -> Result<AnalysisReport> {
    resources::validate(packet, limits)?;
    limits.check_packet_size(captured_length)?;

    let mut report = AnalysisReport {
        captured_length,
        payload_length: packet.payload.len(),
        ..AnalysisReport::default()
    };

    for layer in &packet.layers {
        let protocol = registry.get(&layer.protocol).ok();

        let metadata = protocol.as_ref().map(|protocol| protocol.metadata());

        let mut fields = Vec::new();

        for (name, value) in &layer.fields {
            let description = metadata
                .and_then(|metadata| metadata.fields.iter().find(|field| field.name == *name))
                .map(|field| field.description.clone())
                .unwrap_or_else(|| "No field documentation available".into());

            let relative_span = protocol
                .as_ref()
                .and_then(|protocol| protocol.field_span(name, &layer.fields));

            let mut span = relative_span.and_then(|relative| {
                if !relative.fits(layer.length) {
                    return None;
                }

                let offset = layer
                    .offset
                    .checked_mul(8)?
                    .checked_add(relative.bit_offset)?;

                let absolute = FieldSpan::new(offset, relative.bit_length).ok()?;

                absolute.fits(captured_length).then_some(absolute)
            });

            // Radiotap describes a trailer outside its own header. Only map it
            // when the decoded MAC and opaque payload end exactly before it.
            if layer.protocol.as_str() == "radiotap"
                && name == "fcs"
                && let Some(last) = packet.layers.last()
            {
                span = last
                    .offset
                    .checked_add(last.length)
                    .and_then(|end| end.checked_add(packet.payload.len()))
                    .filter(|end| end.checked_add(4) == Some(captured_length))
                    .and_then(|end| FieldSpan::new(end.checked_mul(8)?, 32).ok());
            }

            if relative_span.is_some() && span.is_none() {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    code: "FIELD_SPAN_INVALID".into(),
                    message: format!("Field {name} has an invalid location"),
                    suggestion: Some("Review protocol field layout".into()),
                    offset: Some(layer.offset),
                });
            }

            fields.push(InspectedField {
                name: name.clone(),
                value: value.clone(),
                description,
                span,
            });
        }

        let name = metadata
            .map(|metadata| metadata.name.clone())
            .unwrap_or_else(|| layer.protocol.to_string());

        let description = protocol
            .as_ref()
            .and_then(|protocol| protocol.explain_layer(&layer.fields))
            .or_else(|| metadata.map(|metadata| metadata.description.clone()))
            .unwrap_or_else(|| "Protocol documentation unavailable".into());

        report.layers.push(InspectedLayer {
            protocol: layer.protocol.to_string(),
            name,
            description,
            offset: layer.offset,
            length: layer.length,
            fields,
        });
    }

    advisor::analyze(&mut report);

    Ok(report)
}
