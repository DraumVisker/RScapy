use std::net::{Ipv4Addr, Ipv6Addr};

use crate::analysis::{AnalysisReport, Finding, Severity};
use rscapy_core::checksum::PseudoHeader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumStatus {
    Valid,
    Invalid,
    NotPresent,
    Unverified,
}

pub fn verify_transport(
    ipv6: bool,
    source: &[u8],
    destination: &[u8],
    protocol: u8,
    segment: &[u8],
) -> ChecksumStatus {
    match protocol {
        6 if segment.len() >= 20 => {
            let header = usize::from(segment[12] >> 4) * 4;

            if header < 20 || header > segment.len() {
                return ChecksumStatus::Unverified;
            }
        }

        17 if segment.len() >= 8 => {}

        58 if ipv6 && segment.len() >= 4 => {}

        _ => return ChecksumStatus::Unverified,
    }

    if source.len() != if ipv6 { 16 } else { 4 } || destination.len() != if ipv6 { 16 } else { 4 } {
        return ChecksumStatus::Unverified;
    }

    if protocol == 17 {
        let length = usize::from(u16::from_be_bytes([segment[4], segment[5]]));

        if length != segment.len() {
            return ChecksumStatus::Unverified;
        }

        if segment[6..8] == [0, 0] {
            return if ipv6 {
                ChecksumStatus::Invalid
            } else {
                ChecksumStatus::NotPresent
            };
        }
    }

    let header = if ipv6 {
        let Ok(src) = <[u8; 16]>::try_from(source) else {
            return ChecksumStatus::Unverified;
        };

        let Ok(dst) = <[u8; 16]>::try_from(destination) else {
            return ChecksumStatus::Unverified;
        };

        let Ok(length) = u32::try_from(segment.len()) else {
            return ChecksumStatus::Unverified;
        };

        PseudoHeader::Ipv6 {
            source: Ipv6Addr::from(src),
            destination: Ipv6Addr::from(dst),
            next_header: protocol,
            length,
        }
    } else {
        let Ok(src) = <[u8; 4]>::try_from(source) else {
            return ChecksumStatus::Unverified;
        };

        let Ok(dst) = <[u8; 4]>::try_from(destination) else {
            return ChecksumStatus::Unverified;
        };

        let Ok(length) = u16::try_from(segment.len()) else {
            return ChecksumStatus::Unverified;
        };

        PseudoHeader::Ipv4 {
            source: Ipv4Addr::from(src),
            destination: Ipv4Addr::from(dst),
            protocol,
            length,
        }
    };

    match header.checksum(segment) {
        Ok(0) => ChecksumStatus::Valid,
        Ok(_) => ChecksumStatus::Invalid,
        Err(_) => ChecksumStatus::Unverified,
    }
}

pub fn analyze(bytes: &[u8], report: &mut AnalysisReport) {
    for pair in report.layers.windows(2) {
        let network = &pair[0];
        let transport = &pair[1];

        let protocol = match transport.protocol.as_str() {
            "tcp" => 6,
            "udp" => 17,
            "icmpv6" => 58,
            _ => continue,
        };

        let ipv6 = network.protocol == "ipv6";

        let Some(header) = bytes.get(network.offset..network.offset.saturating_add(network.length))
        else {
            continue;
        };

        let (source, destination, end) = match network.protocol.as_str() {
            "ipv4" if header.len() >= 20 => {
                let fragment = u16::from_be_bytes([header[6], header[7]]);

                if fragment & 0x3fff != 0 {
                    continue;
                }

                if header[9] != protocol {
                    continue;
                }

                let length = usize::from(u16::from_be_bytes([header[2], header[3]]));

                (
                    &header[12..16],
                    &header[16..20],
                    network.offset.saturating_add(length),
                )
            }

            "ipv6" if header.len() >= 40 => {
                if header[6] != protocol {
                    continue;
                }

                let length = usize::from(u16::from_be_bytes([header[4], header[5]]));

                (
                    &header[8..24],
                    &header[24..40],
                    network.offset.saturating_add(40 + length),
                )
            }

            _ => continue,
        };

        let Some(segment) = bytes.get(transport.offset..end) else {
            continue;
        };

        let status = verify_transport(ipv6, source, destination, protocol, segment);

        let (severity, message, suggestion) = match status {
            ChecksumStatus::Valid => (Severity::Info, "Transport checksum verified", None),

            ChecksumStatus::Invalid => (
                Severity::Warning,
                "Transport checksum mismatch",
                Some("Check capture offloading, corruption or manual checksum settings".into()),
            ),

            ChecksumStatus::NotPresent => {
                (Severity::Info, "Optional IPv4 UDP checksum is absent", None)
            }

            ChecksumStatus::Unverified => (
                Severity::Info,
                "Transport checksum could not be verified",
                Some("Inspect packet length and capture completeness".into()),
            ),
        };

        report.findings.push(Finding {
            severity,
            code: format!("TRANSPORT_CHECKSUM_{status:?}").to_ascii_uppercase(),
            message: format!("{}: {message}", transport.name),
            suggestion,
            offset: Some(transport.offset),
        });
    }
}
