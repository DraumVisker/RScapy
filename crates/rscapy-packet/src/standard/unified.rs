use rscapy_core::{
    limits::ResourceLimits,
    types::{DecodeMode, ProtocolId},
};

use rscapy_registry::{binding::LayerBindings, discovery::ProtocolRegistry};

use crate::{
    analysis::{self, AnalysisReport, Finding, Severity},
    checked::CheckedPipeline,
    layer::Layer,
    payload::Packet,
};

use super::{application, boundary, checks, dns_protocol::DnsProtocol, options};

pub fn registry() -> Result<ProtocolRegistry, String> {
    Ok(super::catalog::Catalog::current()?.registry.clone())
}

pub(super) fn standard_registry() -> Result<ProtocolRegistry, String> {
    let mut registry = super::registry().map_err(|error| error.to_string())?;
    super::wifi::register(&mut registry).map_err(|error| error.to_string())?;

    registry
        .register(DnsProtocol::new().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;

    for kind in [
        super::dhcp_protocol::Kind::Bootp,
        super::dhcp_protocol::Kind::Dhcp,
        super::dhcp_protocol::Kind::Dhcpv6,
    ] {
        registry
            .register(
                super::dhcp_protocol::DhcpProtocol::new(kind).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
    }

    for kind in [
        super::ipv6_extensions::ExtensionKind::HopByHop,
        super::ipv6_extensions::ExtensionKind::Routing,
        super::ipv6_extensions::ExtensionKind::Fragment,
        super::ipv6_extensions::ExtensionKind::Destination,
    ] {
        registry
            .register(
                super::extension_protocol::ExtensionProtocol::new(kind)
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
    }

    Ok(registry)
}

pub fn decode_legacy(protocol: &str, bytes: &[u8]) -> Result<Packet, String> {
    let registry = registry()?;

    let limits = ResourceLimits::default();

    let bindings = LayerBindings::default();

    let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);

    let first = ProtocolId::new(protocol).map_err(|error| error.to_string())?;

    let bounds = boundary::locate(protocol, bytes)?;

    let end = bounds.map_or(bytes.len(), |value| value.captured_end);

    let input = &bytes[..end];

    let mut packet = pipeline
        .decode(first, input, DecodeMode::Permissive)
        .map_err(|error| error.to_string())?;

    let Some(last) = packet.layers.last() else {
        return Ok(packet);
    };

    if last.protocol.as_str() != "udp" {
        return Ok(packet);
    }

    let offset = last.offset;

    let Some(datagram) = input.get(offset..) else {
        return Ok(packet);
    };

    let Some(application_id) = application::select(datagram) else {
        return Ok(packet);
    };

    let application_protocol_id =
        ProtocolId::new(application_id).map_err(|error| error.to_string())?;

    let decoded = registry
        .get(&application_protocol_id)
        .map_err(|error| error.to_string())?
        .decode(&datagram[8..], DecodeMode::Permissive, &limits)
        .map_err(|error| error.to_string())?;

    if decoded.consumed != packet.payload.len() {
        return Ok(packet);
    }

    packet.layers.push(Layer {
        protocol: application_protocol_id,
        fields: decoded.fields,
        offset: offset + 8,
        length: decoded.consumed,
    });

    packet.payload.clear();

    crate::resources::validate(&packet, &limits).map_err(|error| error.to_string())?;

    Ok(packet)
}

pub fn inspect(protocol: &str, bytes: &[u8]) -> Result<(Packet, AnalysisReport), String> {
    let catalog = super::catalog::Catalog::current()?;
    let id = catalog.resolve_id(protocol).map_err(|e| e.to_string())?;
    let packet = catalog.decode(id.as_str(), bytes)?;
    let bounds = boundary::locate(id.as_str(), bytes)?;

    let length = bounds.map_or(bytes.len(), |value| value.captured_end);

    let mut report = analysis::inspect(&packet, length, &catalog.registry, &catalog.limits)
        .map_err(|error| error.to_string())?;

    checks::analyze(&bytes[..length], &mut report);
    super::extension_checks::analyze(bytes, &packet, &mut report);

    if let Some(bounds) = bounds {
        if bounds.trailing_bytes > 0 {
            report.findings.push(Finding {
                severity: Severity::Info,
                code: "TRAILING_BYTES".into(),
                message: format!(
                    "{} bytes outside declared IP boundary",
                    bounds.trailing_bytes,
                ),
                suggestion: Some("Review padding and capture trailers".into()),
                offset: Some(bounds.captured_end),
            });
        }

        if bounds.truncated {
            report.findings.push(Finding {
                severity: Severity::Warning,
                code: "CAPTURE_TRUNCATED".into(),
                message: "Captured IP data is incomplete".into(),
                suggestion: Some("Review capture snaplen".into()),
                offset: Some(bounds.network_offset),
            });
        }
    }

    for layer in &report.layers {
        if !matches!(layer.protocol.as_str(), "tcp" | "ipv4") || layer.length <= 20 {
            continue;
        }

        let start = layer.offset + 20;
        let end = layer.offset + layer.length;

        let Some(data) = bytes.get(start..end) else {
            continue;
        };

        match options::render(&layer.protocol, data) {
            Ok(description) => {
                report.findings.push(Finding {
                    severity: Severity::Info,
                    code: "HEADER_OPTIONS".into(),
                    message: description,
                    suggestion: None,
                    offset: Some(start),
                });
            }

            Err(error) => {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    code: "INVALID_HEADER_OPTIONS".into(),
                    message: error,
                    suggestion: Some("Review option type and length fields".into()),
                    offset: Some(start),
                });
            }
        }
    }

    Ok((packet, report))
}

pub fn decode(protocol: &str, bytes: &[u8]) -> Result<Packet, String> {
    super::catalog::Catalog::current()?.decode(protocol, bytes)
}
