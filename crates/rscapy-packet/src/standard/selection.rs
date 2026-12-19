use std::fmt::Write as _;

use rscapy_core::types::DecodeMode;

use crate::analysis::{AnalysisReport, Finding, Severity};

use super::{analysis, boundary, checks};

pub fn report(protocol: &str, bytes: &[u8]) -> Result<AnalysisReport, String> {
    let bounds = boundary::locate(protocol, bytes)?;

    let end = bounds.map_or(bytes.len(), |value| value.captured_end);

    let packet = &bytes[..end];

    let (_, mut report) = analysis::analyze(protocol, packet, DecodeMode::Permissive)
        .map_err(|error| error.to_string())?;

    checks::analyze(packet, &mut report);

    if let Some(bounds) = bounds {
        if bounds.truncated {
            report.findings.push(Finding {
                severity: Severity::Warning,
                code: "CAPTURE_TRUNCATED".into(),
                message: "Captured IP data is incomplete".into(),
                suggestion: Some("Review capture snaplen and packet length".into()),
                offset: Some(bounds.network_offset),
            });
        }

        if bounds.trailing_bytes > 0 {
            report.findings.push(Finding {
                severity: Severity::Info,
                code: "TRAILING_BYTES".into(),
                message: format!("{} bytes beyond declared IP length", bounds.trailing_bytes,),
                suggestion: Some("Inspect possible padding or capture trailer".into()),
                offset: Some(bounds.captured_end),
            });
        }
    }

    Ok(report)
}

pub fn highlight(bytes: &[u8], bit_offset: usize, bit_length: usize) -> Result<String, String> {
    if bit_length == 0 {
        return Err("Empty field selection".into());
    }

    let end = bit_offset
        .checked_add(bit_length)
        .ok_or("Field range overflow")?;

    let first = bit_offset / 8;

    let last = end.div_ceil(8);

    if last > bytes.len() {
        return Err("Field exceeds captured bytes".into());
    }

    let row_start = (first / 16) * 16;

    let row_end = last.div_ceil(16).saturating_mul(16).min(bytes.len());

    let visible_end = row_end.min(row_start.saturating_add(4096));

    let mut output = String::new();

    let _ = writeln!(output, "Bit offset: {bit_offset} | Width: {bit_length}",);

    for (row, chunk) in bytes[row_start..visible_end].chunks(16).enumerate() {
        let offset = row_start + row * 16;

        let _ = write!(output, "{offset:08x} ");

        for (index, byte) in chunk.iter().enumerate() {
            let position = offset + index;

            if position >= first && position < last {
                let _ = write!(output, "[{byte:02x}]");
            } else {
                let _ = write!(output, " {byte:02x} ");
            }
        }

        let _ = writeln!(output);
    }

    if visible_end < row_end {
        let _ = writeln!(output, "Preview truncated");
    }

    Ok(output)
}

pub fn field(protocol: &str, bytes: &[u8], layer: usize, name: &str) -> Result<String, String> {
    let report = report(protocol, bytes)?;

    let layer = report.layers.get(layer).ok_or("Unknown layer index")?;

    let field = layer
        .fields
        .iter()
        .find(|field| field.name == name)
        .ok_or("Unknown field")?;

    let span = field.span.ok_or("Field location unavailable")?;

    let mut output = format!(
        "{}: {}",
        name,
        crate::analysis::display::format_value(&field.value),
    );

    let _ = writeln!(output);

    output.push_str(&highlight(bytes, span.bit_offset, span.bit_length)?);

    Ok(output)
}
