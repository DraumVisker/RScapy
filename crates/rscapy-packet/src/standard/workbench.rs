use std::fmt::Write as _;

use rscapy_core::types::DecodeMode;
use rscapy_fields::value::FieldValue;

use super::{analysis, checks, dns};
use crate::analysis::display;

pub fn parse_hex(input: &str) -> Result<Vec<u8>, String> {
    let mut hex = String::new();

    for character in input.chars() {
        if character.is_ascii_whitespace()
            || character == char::from(58)
            || character == char::from(45)
        {
            continue;
        }

        if !character.is_ascii_hexdigit() {
            return Err("Invalid hexadecimal character".into());
        }

        if hex.len() >= 131070 {
            return Err("Input limit exceeded".into());
        }

        hex.push(character);
    }

    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err("Invalid hexadecimal length".into());
    }

    (0..hex.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&hex[offset..offset + 2], 16).map_err(|error| error.to_string())
        })
        .collect()
}

fn label(name: &str) -> &str {
    match name {
        "src" => "Source",
        "dst" => "Destination",
        "sport" => "Source port",
        "dport" => "Destination port",
        "sha" => "Sender hardware address",
        "spa" => "Sender protocol address",
        "tha" => "Target hardware address",
        "tpa" => "Target protocol address",
        "htype" => "Hardware type",
        "ptype" => "Protocol type",
        "hlen" => "Hardware length",
        "plen" => "Protocol length",
        "operation" => "Operation",
        "ethertype" => "EtherType",
        "ttl" => "Time to live",
        "vid" => "VLAN ID",
        "seq" => "Sequence number",
        "ack" => "Acknowledgment number",
        "checksum" => "Checksum",
        _ => name,
    }
}

fn value(
    protocol: &str,
    name: &str,
    field: &FieldValue,
    ipv4_arp: bool,
    ethernet_arp: bool,
) -> String {
    match (protocol, name, field) {
        ("arp" | "rarp", "spa" | "tpa", FieldValue::Bytes(bytes))
            if ipv4_arp && bytes.len() == 4 =>
        {
            match <[u8; 4]>::try_from(bytes.as_slice()) {
                Ok(address) => std::net::Ipv4Addr::from(address).to_string(),
                Err(_) => display::format_value(field),
            }
        }

        ("arp" | "rarp", "sha" | "tha", FieldValue::Bytes(bytes))
            if ethernet_arp && bytes.len() == 6 =>
        {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        }

        ("arp" | "rarp", "operation", FieldValue::Unsigned(1)) => "Request (1)".into(),

        ("arp" | "rarp", "operation", FieldValue::Unsigned(2)) => "Reply (2)".into(),

        ("rarp", "operation", FieldValue::Unsigned(3)) => "Reverse request (3)".into(),
        ("rarp", "operation", FieldValue::Unsigned(4)) => "Reverse reply (4)".into(),
        ("arp" | "rarp", "htype", FieldValue::Unsigned(1)) => "Ethernet (1)".into(),

        (_, "ethertype" | "ptype", FieldValue::Unsigned(number)) => {
            let description = match number {
                0x0800 => "IPv4",
                0x0806 => "ARP",
                0x8035 => "RARP",
                0x86dd => "IPv6",
                0x8100 => "802.1Q VLAN",
                0x88a8 => "802.1ad",
                _ => "Unknown",
            };

            format!("{description} (0x{number:04x})")
        }

        ("tcp", "flags", FieldValue::Unsigned(number)) => {
            let flags = [
                (0x80u128, "CWR"),
                (0x40, "ECE"),
                (0x20, "URG"),
                (0x10, "ACK"),
                (0x08, "PSH"),
                (0x04, "RST"),
                (0x02, "SYN"),
                (0x01, "FIN"),
            ];

            let names = flags
                .iter()
                .filter(|(bit, _)| *number & *bit != 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(" | ");

            let names = if names.is_empty() {
                "None".into()
            } else {
                names
            };

            format!("{names} (0x{number:02x})")
        }

        _ => display::format_protocol_value(protocol, name, field),
    }
}

pub fn inspect(first: &str, bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > 65535 {
        return Err("Interactive packet size limit".into());
    }

    if first.eq_ignore_ascii_case("dns") {
        return dns::parse(bytes).map(|message| dns::render(&message));
    }

    let (_, mut report) = analysis::analyze(first, bytes, DecodeMode::Permissive)
        .map_err(|error| error.to_string())?;

    checks::analyze(bytes, &mut report);

    let mut output = String::new();

    let _ = writeln!(output, "=== PACKET SUMMARY ===");
    let _ = writeln!(output, "{}", display::summary(&report));

    for layer in &report.layers {
        let _ = writeln!(output);
        let _ = writeln!(output, "=== {} ===", display::safe_text(&layer.name),);

        let _ = writeln!(
            output,
            "Offset: {} | Header: {} bytes",
            layer.offset, layer.length,
        );

        let ipv4_arp = layer
            .fields
            .iter()
            .any(|field| field.name == "ptype" && field.value == FieldValue::Unsigned(0x0800));

        let ethernet_arp = layer
            .fields
            .iter()
            .any(|field| field.name == "htype" && field.value == FieldValue::Unsigned(1));

        let mut fields = layer
            .fields
            .iter()
            .filter(|field| !field.name.starts_with(char::from(95)))
            .collect::<Vec<_>>();

        fields.sort_by_key(|field| field.span.map_or(usize::MAX, |span| span.bit_offset));

        for field in fields {
            let formatted = value(
                &layer.protocol,
                &field.name,
                &field.value,
                ipv4_arp,
                ethernet_arp,
            );

            let _ = writeln!(output, "{:26} {}", label(&field.name), formatted,);

            if let Some(span) = field.span {
                let _ = writeln!(
                    output,
                    "  Bit offset: {} | Width: {}",
                    span.bit_offset, span.bit_length,
                );
            }
        }

        let _ = writeln!(
            output,
            "Explanation: {}",
            display::safe_text(&layer.description),
        );

        if layer.protocol == "udp" {
            let end = layer.offset.saturating_add(layer.length);

            let port53 = layer.fields.iter().any(|field| {
                matches!(field.name.as_str(), "sport" | "dport")
                    && field.value == FieldValue::Unsigned(53)
            });

            if port53
                && let Some(header) = bytes.get(layer.offset..end)
                && header.len() >= 8
            {
                let length = usize::from(u16::from_be_bytes([header[4], header[5]]));

                if length >= 8
                    && let Some(payload) = bytes.get(end..layer.offset.saturating_add(length))
                {
                    match dns::parse(payload) {
                        Ok(message) => {
                            let _ = writeln!(output, "=== DNS (port-based candidate) ===",);

                            let _ = writeln!(output, "{}", dns::render(&message),);
                        }

                        Err(error) => {
                            let _ = writeln!(
                                output,
                                "[INFO] DNS not decoded: {}",
                                display::safe_text(&error),
                            );
                        }
                    }
                }
            }
        }
    }

    let _ = writeln!(output);
    let _ = writeln!(output, "=== HEX / ASCII ===");

    let _ = writeln!(output, "{}", display::hexdump(bytes, 4096),);

    let _ = writeln!(output, "=== PACKET ADVISOR ===");

    let _ = writeln!(output, "{}", display::diagnose(&report),);

    Ok(output)
}
