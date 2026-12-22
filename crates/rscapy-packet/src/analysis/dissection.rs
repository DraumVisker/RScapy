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
                            .is_some_and(|(end, limit)| end <= limit)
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
        let height = 100 + (rows * 24).max(self.fields.len() * 25) + 50;

        let mut svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1240\" height=\"{height}\" viewBox=\"0 0 1240 {height}\">"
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

        text(
            &mut svg,
            24,
            100,
            14,
            "#f8f8f2",
            "Protocol / Field / Absolute bit range",
        );

        text(
            &mut svg,
            625,
            100,
            14,
            "#f8f8f2",
            "Offset      Captured bytes",
        );

        for (index, field) in self.fields.iter().enumerate() {
            let y = 124 + index * 25;
            let color = COLORS[field.color % COLORS.len()];

            text(
                &mut svg,
                24,
                y,
                12,
                color,
                &format!("{}.{}", short(&field.layer, 16), short(&field.name, 24),),
            );

            if let Some((start, length)) = field.bit_offset.zip(field.bit_length) {
                text(
                    &mut svg,
                    310,
                    y,
                    11,
                    "#f8f8f2",
                    &format!("{}.{} +{}b", start / 8, start % 8, length),
                );
            } else {
                text(&mut svg, 310, y, 11, "#ffb86c", "Location unknown");
            }

            if let Some(range) = field.byte_range() {
                let mut start = range.start;

                while start < range.end {
                    let end = range.end.min((start / 16 + 1) * 16);

                    let x1 = 720 + (start % 16) * 30;
                    let x2 = x1 + (end - start) * 30;
                    let row_y = 120 + (start / 16) * 24;

                    writeln!(
                        svg,
                        "<path d=\"M 450 {} C 510 {}, 545 {}, {} {}\" stroke=\"{color}\" stroke-width=\"1\" opacity=\"0.6\" fill=\"none\"/>",
                        y - 4,
                        y - 4,
                        row_y + 5,
                        x1,
                        row_y + 5,
                    ).unwrap();

                    writeln!(
                        svg,
                        "<path d=\"M {x1} {} H {x2}\" stroke=\"{color}\" stroke-width=\"3\" opacity=\"0.8\"/>",
                        row_y + 11,
                    ).unwrap();

                    start = end;
                }
            }
        }

        for (row, chunk) in self.bytes.chunks(16).enumerate() {
            let y = 124 + row * 24;

            text(
                &mut svg,
                625,
                y,
                12,
                "#a6accd",
                &format!("{:08x}", row * 16),
            );

            for (column, byte) in chunk.iter().enumerate() {
                let x = 720 + column * 30;

                let absolute = row * 16 + column;

                let color = self
                    .fields
                    .iter()
                    .find(|field| field.contains_byte(absolute))
                    .map_or("#f8f8f2", |field| COLORS[field.color % COLORS.len()]);

                text(&mut svg, x + 3, y, 13, color, &format!("{byte:02x}"));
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
    value
        .chars()
        .take(limit)
        .map(|c| if c.is_control() { char::from(63) } else { c })
        .collect()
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
        "<text x=\"{x}\" y=\"{y}\" font-family=\"monospace\" font-size=\"{size}\" fill=\"{color}\">{}</text>",
        escape(value),
    ).unwrap();
}
