use std::fmt::Write as _;

use rscapy_fields::value::FieldValue;

use super::model::AnalysisReport;

pub fn safe_text(text: &str) -> String {
    text.chars()
        .take(4096)
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

pub fn format_value(value: &FieldValue) -> String {
    match value {
        FieldValue::Auto => "AUTO".into(),

        FieldValue::Null => "NULL".into(),

        FieldValue::Unsigned(value) => {
            format!("{value} (0x{value:x})")
        }

        FieldValue::Signed(value) => value.to_string(),

        FieldValue::Boolean(value) => value.to_string(),

        FieldValue::Text(value) => safe_text(value),

        FieldValue::Bytes(bytes) => {
            let mut output = bytes
                .iter()
                .take(32)
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");

            if bytes.len() > 32 {
                let _ = write!(output, " ... ({} bytes)", bytes.len(),);
            }

            output
        }

        FieldValue::Sequence(values) => {
            format!("Sequence [{} items]", values.len())
        }

        FieldValue::Structure(fields) => {
            format!("Structure [{} fields]", fields.len())
        }

        _ => safe_text(&format!("{value:?}")),
    }
}

pub fn summary(report: &AnalysisReport) -> String {
    let names = report
        .layers
        .iter()
        .map(|layer| safe_text(&layer.name))
        .collect::<Vec<_>>()
        .join(" / ");

    let names = if names.is_empty() {
        "Raw".into()
    } else {
        names
    };

    format!(
        "{} bytes | {} | Payload: {} bytes | Warnings: {} | Errors: {}",
        report.captured_length,
        names,
        report.payload_length,
        report.warnings(),
        report.errors(),
    )
}

pub fn details(report: &AnalysisReport) -> String {
    format!(
        "{}\n{}\n{}",
        summary(report),
        tree(report),
        diagnose(report)
    )
}

pub fn tree(report: &AnalysisReport) -> String {
    let mut output = String::new();

    let _ = writeln!(output, "Packet: {} bytes", report.captured_length,);

    for (index, layer) in report.layers.iter().enumerate() {
        let _ = writeln!(
            output,
            "  Layer {}: {} [offset={}, length={}]",
            index,
            safe_text(&layer.name),
            layer.offset,
            layer.length,
        );

        for field in &layer.fields {
            let _ = writeln!(
                output,
                "    {}: {}",
                safe_text(&field.name),
                format_protocol_value(&layer.protocol, &field.name, &field.value),
            );

            if let Some(span) = field.span {
                let _ = writeln!(
                    output,
                    "      Bit offset: {}, length: {} bits",
                    span.bit_offset, span.bit_length,
                );
            }
        }
    }

    let _ = writeln!(output, "  Raw payload: {} bytes", report.payload_length,);

    output
}

pub fn explain(report: &AnalysisReport) -> String {
    let mut output = String::new();

    for layer in &report.layers {
        let _ = writeln!(output, "{}", safe_text(&layer.name),);

        let _ = writeln!(output, "  {}", safe_text(&layer.description),);

        for field in &layer.fields {
            let _ = writeln!(
                output,
                "  {}: {}",
                safe_text(&field.name),
                safe_text(&field.description),
            );
        }
    }

    output
}

pub fn diagnose(report: &AnalysisReport) -> String {
    let mut output = String::new();

    if report.findings.is_empty() {
        return "No structural findings reported".into();
    }

    for finding in &report.findings {
        let _ = writeln!(
            output,
            "[{:?}] {}: {}",
            finding.severity,
            safe_text(&finding.code),
            safe_text(&finding.message),
        );

        if let Some(offset) = finding.offset {
            let _ = writeln!(output, "  Offset: {offset}",);
        }

        if let Some(suggestion) = &finding.suggestion {
            let _ = writeln!(output, "  Suggestion: {}", safe_text(suggestion),);
        }
    }

    output
}

/// Single-line hexadecimal and printable ASCII columns, without terminal escapes.
pub fn linehexdump(data: &[u8], only_ascii: bool, only_hex: bool) -> String {
    let mut output = String::new();
    if !only_ascii {
        for (index, byte) in data.iter().enumerate() {
            if index != 0 {
                output.push(' ');
            }
            let _ = write!(output, "{byte:02X}");
        }
        if !only_hex {
            output.push_str("  ");
        }
    }
    if !only_hex {
        output.extend(data.iter().map(|&byte| match byte {
            32..=126 => char::from(byte),
            _ => '.',
        }));
    }
    output
}

/// Lowercase hexadecimal bytes suitable for a C initializer.
pub fn chexdump(data: &[u8]) -> String {
    let mut output = String::new();
    for (index, byte) in data.iter().enumerate() {
        if index != 0 {
            output.push_str(", ");
        }
        let _ = write!(output, "0x{byte:02x}");
    }
    output
}

pub fn repr_hex(data: &[u8]) -> String {
    let mut output = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn hexdump(data: &[u8], limit: usize) -> String {
    let mut output = String::new();

    let visible = data.len().min(limit).min(65536);

    for (index, chunk) in data[..visible].chunks(16).enumerate() {
        let _ = write!(output, "{:08x}  ", index * 16,);

        for byte in chunk {
            let _ = write!(output, "{byte:02x} ");
        }

        for _ in chunk.len()..16 {
            output.push_str("   ");
        }

        output.push_str(" |");

        for byte in chunk {
            let character = if (32..=126).contains(byte) {
                char::from(*byte)
            } else {
                char::from(46)
            };

            output.push(character);
        }

        output.push(char::from(124));
        output.push(char::from(10));
    }

    if visible < data.len() {
        let _ = writeln!(output, "... {} bytes omitted", data.len() - visible,);
    }

    output
}

pub fn bindump(data: &[u8], limit: usize) -> String {
    let visible = data.len().min(limit).min(4096);

    let mut output = String::new();

    for (index, byte) in data[..visible].iter().enumerate() {
        let _ = writeln!(output, "{index:08x}  {byte:08b}  0x{byte:02x}",);
    }

    if visible < data.len() {
        let _ = writeln!(output, "... {} bytes omitted", data.len() - visible,);
    }

    output
}

pub fn format_protocol_value(protocol: &str, field: &str, value: &FieldValue) -> String {
    if let FieldValue::Bytes(bytes) = value {
        match (protocol, field, bytes.len()) {
            ("ethernet", "src" | "dst", 6)
            | ("dot11", "addr1" | "addr2" | "addr3" | "addr4", 6) => {
                return bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
            }

            ("ipv4", "src" | "dst", 4) => {
                if let Ok(octets) = <[u8; 4]>::try_from(bytes.as_slice()) {
                    return std::net::Ipv4Addr::from(octets).to_string();
                }
            }

            ("ipv6", "src" | "dst", 16) => {
                if let Ok(octets) = <[u8; 16]>::try_from(bytes.as_slice()) {
                    return std::net::Ipv6Addr::from(octets).to_string();
                }
            }

            _ => {}
        }
    }

    format_value(value)
}
