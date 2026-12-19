use rscapy_core::error::Result;
use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::{DecodeMode, ProtocolId};

use crate::analysis::{AnalysisReport, Finding, Severity, inspect};

use crate::checked::CheckedPipeline;
use crate::payload::Packet;

pub fn analyze(first: &str, bytes: &[u8], mode: DecodeMode) -> Result<(Packet, AnalysisReport)> {
    let registry = super::registry()?;
    let bindings = super::bindings();
    let limits = ResourceLimits::default();

    let pipeline = CheckedPipeline::new(&registry, &bindings, &limits);

    let packet = pipeline.decode(ProtocolId::new(first)?, bytes, mode)?;

    let mut report = inspect(&packet, bytes.len(), &registry, &limits)?;

    for layer in &report.layers {
        let end = layer.offset.saturating_add(layer.length);

        let Some(header) = bytes.get(layer.offset..end) else {
            continue;
        };

        if layer.protocol == "ipv4" && rscapy_core::checksum::internet_checksum(header) != 0 {
            report.findings.push(Finding {
                severity: Severity::Warning,
                code: "IPV4_CHECKSUM_MISMATCH".into(),
                message: "Invalid IPv4 header checksum".into(),
                suggestion: Some("Inspect checksum offloading or manually assigned fields".into()),
                offset: Some(layer.offset + 10),
            });
        }

        if layer.protocol == "ipv4" && header.get(8) == Some(&0) {
            report.findings.push(Finding {
                severity: Severity::Warning,
                code: "IPV4_TTL_ZERO".into(),
                message: "IPv4 TTL is zero".into(),
                suggestion: Some("Inspect packet origin and routing context".into()),
                offset: Some(layer.offset + 8),
            });
        }

        if layer.protocol == "arp" && header.get(6..8) == Some(&[0, 1]) {
            report.findings.push(Finding {
                severity: Severity::Info,
                code: "ARP_REQUEST".into(),
                message: "ARP address resolution request".into(),
                suggestion: Some("Inspect corresponding ARP replies in the capture".into()),
                offset: Some(layer.offset + 6),
            });
        }
    }

    Ok((packet, report))
}
