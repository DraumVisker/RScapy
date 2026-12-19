use crate::{
    analysis::{AnalysisReport, Finding, Severity},
    payload::Packet,
};

use super::{
    checks::{self, ChecksumStatus},
    ipv6_extensions,
};

pub fn analyze(bytes: &[u8], packet: &Packet, report: &mut AnalysisReport) {
    for layer in &packet.layers {
        if layer.protocol.as_str() != "ipv6" {
            continue;
        }

        let Some(ipv6) = bytes.get(layer.offset..) else {
            continue;
        };

        let Ok(chain) = ipv6_extensions::parse(ipv6) else {
            continue;
        };

        if chain.headers.is_empty() {
            continue;
        }

        let offset = layer.offset + chain.upper_offset;

        if chain.requires_reassembly {
            report.findings.push(Finding {
                severity: Severity::Info,

                code: "FRAGMENT_REASSEMBLY_REQUIRED".into(),

                message: "Upper-layer validation requires reassembly".into(),

                suggestion: None,

                offset: Some(offset),
            });

            continue;
        }

        if chain
            .headers
            .iter()
            .any(|header| header.segments_left.is_some_and(|n| n != 0))
        {
            report.findings.push(Finding {
                severity: Severity::Info,

                code: "TRANSPORT_CHECKSUM_UNVERIFIED".into(),

                message: "Routing header may change pseudo-header destination".into(),

                suggestion: None,

                offset: Some(offset),
            });

            continue;
        }

        if !matches!(chain.upper_protocol, 6 | 17 | 58) {
            continue;
        }

        let Ok(payload) = chain.upper_payload(ipv6) else {
            continue;
        };

        let status = checks::verify_transport(
            true,
            &ipv6[8..24],
            &ipv6[24..40],
            chain.upper_protocol,
            payload,
        );

        let severity = if matches!(status, ChecksumStatus::Invalid) {
            Severity::Warning
        } else {
            Severity::Info
        };

        report.findings.push(Finding {
            severity,

            code: format!("TRANSPORT_CHECKSUM_{status:?}").to_uppercase(),

            message: format!("IPv6 extension-chain transport checksum: {status:?}"),

            suggestion: None,

            offset: Some(offset),
        });
    }
}
