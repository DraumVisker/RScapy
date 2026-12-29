//! Graphical packet dissection with validated absolute bit spans.
//! Exported diagrams contain captured packet bytes.

use std::fmt::Write;

use super::AnalysisReport;

pub const MAX_EXPORT_BYTES: usize = 4096;
pub const MAX_FIELDS: usize = 512;

const COLORS: [&str; 8] = [
    "#bd93f9", "#8be9fd", "#50fa7b", "#ffb86c", "#ff79c6", "#f1fa8c", "#6272a4", "#ff5555",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DissectionField {
    pub layer: String,
    pub name: String,
    pub bit_offset: Option<usize>,
    pub bit_length: Option<usize>,
    pub color: usize,
}

impl DissectionField {
    pub fn byte_range(&self) -> Option<std::ops::Range<usize>> {
        let start = self.bit_offset?;
        let length = self.bit_length?;

        if length == 0 {
            return None;
        }

        let end = start.checked_add(length)?;

        Some(start / 8..end.div_ceil(8))
    }

    pub fn contains_byte(&self, offset: usize) -> bool {
        self.byte_range()
            .is_some_and(|range| range.contains(&offset))
    }
}

#[derive(Debug, Clone)]
pub struct Dissection {
    pub bytes: Vec<u8>,
    pub fields: Vec<DissectionField>,
    pub warning: Option<String>,
}

impl Dissection {
    pub fn inspect(protocol: &str, bytes: &[u8]) -> Self {
        match crate::standard::unified::inspect(protocol, bytes) {
            Ok((_, report)) => Self::from_report(bytes, &report),
            Err(error) => Self::raw(bytes, error),
        }
    }

    pub fn raw(bytes: &[u8], reason: String) -> Self {
        Self {
            bytes: bytes.to_vec(),
            fields: Vec::new(),
            warning: Some(reason),
        }
    }

    pub fn from_report(bytes: &[u8], report: &AnalysisReport) -> Self {
        Self::from_report_with_sources(bytes, report).0
    }

    /// Return the original (layer, field) indices in diagram order. Protocol names
    /// alone cannot identify repeated layers, especially for unspanned fields.
    pub fn from_report_with_sources(
        bytes: &[u8],
        report: &AnalysisReport,
    ) -> (Self, Vec<(usize, usize)>) {
        let mut fields = Vec::new();
        let mut limited = false;

        for (index, layer) in report.layers.iter().enumerate() {
            let layer_start = layer.offset.checked_mul(8);
            let layer_end = layer
                .offset
                .checked_add(layer.length)
                .and_then(|value| value.checked_mul(8));

            for (field_index, field) in layer.fields.iter().enumerate() {
                if field.name.starts_with("_") {
                    continue;
                }

                if fields.len() >= MAX_FIELDS {
                    limited = true;
                    break;
                }

                let span = field.span.filter(|span| {
                    span.bit_length > 0
                        && span.fits(bytes.len().min(report.captured_length))
                        && layer_start.is_some_and(|start| span.bit_offset >= start)
                        && span
                            .bit_offset
                            .checked_add(span.bit_length)
                            .zip(layer_end)
                            .is_some_and(|(end, limit)| {
                                end <= limit
                                    || (layer.protocol == "radiotap"
                                        && field.name == "fcs"
                                        && span.bit_length == 32
                                        && span.bit_offset >= limit
                                        && end.checked_div(8) == Some(report.captured_length))
                            })
                });

                fields.push((
                    DissectionField {
                        layer: layer.protocol.clone(),
                        name: field.name.clone(),
                        bit_offset: span.map(|value| value.bit_offset),
                        bit_length: span.map(|value| value.bit_length),
                        color: index % COLORS.len(),
                    },
                    (index, field_index),
                ));
            }

            if limited {
                break;
            }
        }

        fields.sort_by_key(|(field, _)| field.bit_offset.unwrap_or(usize::MAX));
        let (fields, sources) = fields.into_iter().unzip();
        (
            Self {
                bytes: bytes.to_vec(),
                fields,
                warning: limited.then(|| "Field display limit reached; raw bytes preserved".into()),
            },
            sources,
        )
    }

    pub fn summary(&self) -> String {
        format!(
            "Packet dissection: {} bytes, {} fields",
            self.bytes.len(),
            self.fields.len(),
        )
    }

    pub fn svg(&self) -> Result<String, String> {
        if self.bytes.len() > MAX_EXPORT_BYTES {
            return Err(
                "Single SVG export is limited to 4096 bytes; original packet is unchanged".into(),
            );
        }

        // Callers can construct a diagram directly without going through from_report.
        if self.fields.len() > MAX_FIELDS {
            return Err("Diagram exceeds the 512-field export limit".into());
        }
        for field in &self.fields {
            match (field.bit_offset, field.bit_length) {
                (None, None) => {}
                (Some(_), Some(_))
                    if field
                        .byte_range()
                        .is_some_and(|r| r.end <= self.bytes.len()) => {}
                _ => return Err("Invalid or out-of-bounds dissection field span".into()),
            }
        }
        let rows = self.bytes.len().div_ceil(16);
        let dump = 146 + self.fields.len() * 25;
        let height = dump + rows * 24 + 46;

        let mut svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1120\" height=\"{height}\" viewBox=\"0 0 1120 {height}\">"
        );

        svg.push_str("<rect width=\"100%\" height=\"100%\" fill=\"#282a36\"/>");

        text(
            &mut svg,
            24,
            32,
            22,
            "#bd93f9",
            "RScapy - Graphical Packet Dissection",
        );

        text(&mut svg, 24, 57, 13, "#f8f8f2", &self.summary());

        if let Some(warning) = &self.warning {
            text(&mut svg, 24, 78, 12, "#ffb86c", &short(warning, 100));
        }

        text(&mut svg, 24, 100, 14, "#f8f8f2", "Layer / field");
        text(&mut svg, 390, 100, 14, "#f8f8f2", "Byte.bit + bits");
        text(&mut svg, 600, 100, 14, "#f8f8f2", "Bytes (inclusive)");
        text(
            &mut svg,
            780,
            100,
            14,
            "#f8f8f2",
            "Covering bytes (hex, first 12)",
        );
        for (index, field) in self.fields.iter().enumerate() {
            let y = 124 + index * 25;
            let color = COLORS[field.color % COLORS.len()];
            let label = format!("{}.{}", short(&field.layer, 16), short(&field.name, 24));
            text(&mut svg, 24, y, 13, color, &label);
            let (Some(range), Some(start), Some(bits)) =
                (field.byte_range(), field.bit_offset, field.bit_length)
            else {
                text(&mut svg, 390, y, 13, "#ffb86c", "Location unknown");
                continue;
            };
            text(
                &mut svg,
                390,
                y,
                13,
                "#f8f8f2",
                &format!("{}.{} +{bits}b", start / 8, start % 8),
            );
            writeln!(svg, "<path d=\"M 530 {} h 50 m -6 -4 l 6 4 -6 4\" stroke=\"{color}\" stroke-width=\"2\" fill=\"none\"/>", y - 5).unwrap();
            text(
                &mut svg,
                600,
                y,
                13,
                color,
                &format!("{}..{}", range.start, range.end - 1),
            );
            let bytes = &self.bytes[range];
            let mut hex = String::new();
            for byte in bytes.iter().take(12) {
                write!(hex, "{byte:02x} ").unwrap();
            }
            if bytes.len() > 12 {
                hex.push_str("...");
            }
            text(&mut svg, 780, y, 13, color, &hex);
        }
        text(&mut svg, 24, dump, 14, "#bd93f9", "Hex offset");
        text(&mut svg, 160, dump, 14, "#bd93f9", "Captured bytes");
        text(&mut svg, 800, dump, 14, "#bd93f9", "ASCII");
        for (row, chunk) in self.bytes.chunks(16).enumerate() {
            let y = dump + (row + 1) * 24;
            text(&mut svg, 24, y, 14, "#a6accd", &format!("{:08x}", row * 16));
            for (column, byte) in chunk.iter().enumerate() {
                let ascii = if byte.is_ascii_graphic() {
                    char::from(*byte)
                } else {
                    '.'
                };
                text(
                    &mut svg,
                    160 + column * 36,
                    y,
                    14,
                    "#f8f8f2",
                    &format!("{byte:02x}"),
                );
                text(
                    &mut svg,
                    800 + column * 16,
                    y,
                    14,
                    "#8be9fd",
                    &ascii.to_string(),
                );
            }
        }

        text(
            &mut svg,
            24,
            height - 12,
            11,
            "#ffb86c",
            "Sensitive: diagram includes captured bytes. Bit ranges are zero-based.",
        );

        svg.push_str("</svg>");
        svg.push(char::from(10));

        Ok(svg)
    }

    pub fn png(&self) -> Result<Vec<u8>, String> {
        use resvg::{tiny_skia, usvg};

        let svg = self.svg()?;

        let options = usvg::Options::default();
        let fonts = usvg::FontdbResolver::system();
        let resolvers = usvg::Resolvers {
            font: &fonts,
            ..Default::default()
        };
        let tree =
            usvg::Tree::from_str(&svg, &options, &resolvers).map_err(|error| error.to_string())?;

        let size = tree.size().to_int_size();

        let pixels = u64::from(size.width()) * u64::from(size.height());

        if pixels > 24_000_000 {
            return Err("PNG pixel limit exceeded".into());
        }

        let mut pixmap = tiny_skia::Pixmap::new(size.width(), size.height())
            .ok_or("Cannot allocate PNG raster")?;

        resvg::render(
            &tree,
            tiny_skia::Transform::identity(),
            &mut pixmap.as_mut(),
        );

        pixmap.encode_png().map_err(|error| error.to_string())
    }
}

fn short(value: &str, limit: usize) -> String {
    let clean = |c: char| if c.is_control() { '?' } else { c };
    let mut chars = value.chars().map(clean);
    let mut label: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() && limit > 0 {
        // Field names often share a long prefix. Keep the distinguishing end
        // while bounding the work even for caller-provided labels.
        let tail = 6.min(limit - 1);
        label = label.chars().take(limit - tail - 1).collect();
        label.push('…');
        let suffix: String = value.chars().rev().take(tail).map(clean).collect();
        label.extend(suffix.chars().rev());
    }
    label
}

fn escape(value: &str) -> String {
    value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace(char::from(34), "&quot;")
        .replace(char::from(39), "&apos;")
}

fn text(svg: &mut String, x: usize, y: usize, size: usize, color: &str, value: &str) {
    writeln!(
        svg,
        "<text x=\"{x}\" y=\"{y}\" font-family=\"DejaVu Sans Mono, Liberation Mono, Courier New, monospace\" font-size=\"{size}\" fill=\"{color}\">{}</text>",
        escape(value),
    ).unwrap();
}
