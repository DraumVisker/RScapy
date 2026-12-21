//! Offline packet diagrams. Only names and structural metadata enter the document.

use crate::analysis::AnalysisReport;
use std::fmt::Write;

const ROWS: usize = 22;
const MAX_PAGES: usize = 32;
const MAX_BYTES: usize = 1024 * 1024;
const TRACK: usize = 220;

/// Render a printable PostScript document. Invalid geometry or oversized reports return an error.
pub fn psdump(report: &AnalysisReport) -> Result<Vec<u8>, String> {
    render(report, Format::Ps)
}

/// Render a PDF with the same layout and limits as [`psdump`].
pub fn pdfdump(report: &AnalysisReport) -> Result<Vec<u8>, String> {
    render(report, Format::Pdf)
}

#[derive(Clone, Copy)]
enum Format {
    Ps,
    Pdf,
}

// Both formats use parenthesized strings. Keep labels single-line and fixed-width,
// and never scan the remainder of an arbitrarily large input string.
fn label(input: &str, width: usize) -> String {
    let mut chars = input.chars();
    let mut text: String = chars
        .by_ref()
        .take(width)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if chars.next().is_some() {
        text.truncate(width - 3);
        text.push_str("...");
    }
    text
}

struct Page {
    format: Format,
    commands: String,
    rows: usize,
}

impl Page {
    fn new(format: Format, number: usize, report: &AnalysisReport) -> Self {
        let mut page = Self {
            format,
            commands: String::new(),
            rows: 0,
        };
        page.text(32, 752, 16, "Packet field layout");
        page.text(505, 752, 10, &format!("Page {number}"));
        page.text(
            32,
            730,
            9,
            &format!(
                "Captured: {} bytes    Payload: {} bytes",
                report.captured_length, report.payload_length
            ),
        );
        page.text(32, 710, 9, "Field");
        page.text(168, 710, 9, "Absolute byte.bit / span");
        page.text(360, 710, 9, "Layer start                     end");
        page.text(
            32,
            32,
            8,
            "Zero-based byte.bit, inclusive endpoints. Bars scaled to layer; minimum width 1 pt.",
        );
        page
    }

    fn text(&mut self, x: usize, y: usize, size: usize, text: &str) {
        let escaped = text
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        match self.format {
            Format::Ps => writeln!(self.commands, "0 setgray /Courier findfont {size} scalefont setfont {x} {y} moveto ({escaped}) show"),
            Format::Pdf => writeln!(self.commands, "0 g BT /F1 {size} Tf {x} {y} Td ({escaped}) Tj ET"),
        }.unwrap();
    }

    fn rect(&mut self, x: usize, y: usize, w: usize, h: usize, gray: &str) {
        match self.format {
            Format::Ps => writeln!(self.commands, "{gray} setgray {x} {y} {w} {h} rectfill"),
            Format::Pdf => writeln!(self.commands, "{gray} g {x} {y} {w} {h} re f"),
        }
        .unwrap();
    }

    fn next_row(&mut self) -> usize {
        self.rows += 1;
        710 - self.rows * 29
    }
}

fn render(report: &AnalysisReport, format: Format) -> Result<Vec<u8>, String> {
    let captured = report
        .captured_length
        .checked_mul(8)
        .ok_or("capture size overflow")?;
    if report.payload_length > report.captured_length {
        return Err("payload exceeds capture".into());
    }
    let mut pages = Vec::new();
    let mut page = Page::new(format, 1, report);
    if report.layers.is_empty() {
        page.text(32, 675, 10, "No inspected layers");
    }
    for (index, layer) in report.layers.iter().enumerate() {
        let start = layer.offset.checked_mul(8).ok_or("layer offset overflow")?;
        let bits = layer.length.checked_mul(8).ok_or("layer size overflow")?;
        let end = start
            .checked_add(bits)
            .filter(|&n| n <= captured)
            .ok_or("layer exceeds capture")?;
        let title = format!(
            "Layer {}: {}  {}",
            index + 1,
            label(&layer.protocol, 18),
            label(&layer.name, 32)
        );
        let mut fields = layer.fields.iter().peekable();
        loop {
            // Never strand a layer heading at the bottom of a page.
            if page.rows + 1 + usize::from(fields.peek().is_some()) > ROWS {
                if pages.len() + 1 >= MAX_PAGES {
                    return Err("layout exceeds 32 pages".into());
                }
                pages.push(page.commands);
                page = Page::new(format, pages.len() + 1, report);
            }
            let y = page.next_row();
            page.rect(28, y - 10, 556, 26, "0.88");
            page.text(32, y, 9, &title);
            page.text(
                320,
                y,
                8,
                &format!("byte {} / {} bytes", layer.offset, layer.length),
            );
            for field in fields.by_ref().take(ROWS - page.rows) {
                let y = page.next_row();
                page.text(32, y, 8, &label(&field.name, 27));
                let Some(span) = field.span else {
                    page.text(168, y, 8, "Location unknown");
                    continue;
                };
                let first = span.bit_offset;
                let stop = first
                    .checked_add(span.bit_length)
                    .filter(|&n| first >= start && n > first && n <= end)
                    .ok_or("invalid field span outside layer or empty")?;
                let last = stop - 1;
                page.text(
                    168,
                    y + 5,
                    7,
                    &format!("{}.{} - {}.{}", first / 8, first % 8, last / 8, last % 8),
                );
                page.text(168, y - 5, 8, &format!("{} bits", span.bit_length));
                // A nonempty, contained span guarantees bits > 0. Widen before scaling.
                let scale = |pos: usize| (pos - start) as u128 * TRACK as u128;
                let left = (scale(first) / bits as u128) as usize;
                let right = scale(stop).div_ceil(bits as u128) as usize;
                page.rect(360, y - 3, TRACK, 12, "0.92");
                page.rect(360 + left, y - 3, right - left, 12, "0.25");
            }
            if fields.peek().is_none() {
                break;
            }
        }
    }
    pages.push(page.commands);
    let document = match format {
        Format::Ps => postscript(&pages),
        Format::Pdf => pdf(&pages),
    };
    if document.len() > MAX_BYTES {
        return Err("layout exceeds 1 MiB".into());
    }
    Ok(document.into_bytes())
}

fn postscript(pages: &[String]) -> String {
    let mut out = format!(
        "%!PS-Adobe-3.0\n%%BoundingBox: 0 0 612 792\n%%LanguageLevel: 2\n%%Pages: {}\n%%EndComments\n",
        pages.len()
    );
    for (i, commands) in pages.iter().enumerate() {
        let n = i + 1;
        writeln!(out, "%%Page: {n} {n}\n{commands}showpage").unwrap();
    }
    out.push_str("%%EOF\n");
    out
}

fn pdf(pages: &[String]) -> String {
    let mut out = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    let mut object = |body: &str| {
        offsets.push(out.len());
        writeln!(out, "{} 0 obj\n{body}\nendobj", offsets.len()).unwrap();
    };
    object("<< /Type /Catalog /Pages 2 0 R >>");
    // Objects 1-3 are shared; each page then owns a page/stream pair.
    let kids: String = (0..pages.len())
        .map(|i| format!("{} 0 R ", 4 + 2 * i))
        .collect();
    object(&format!(
        "<< /Type /Pages /Count {} /Kids [{kids}] /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> >>",
        pages.len()
    ));
    object("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");
    for (i, commands) in pages.iter().enumerate() {
        object(&format!(
            "<< /Type /Page /Parent 2 0 R /Contents {} 0 R >>",
            5 + 2 * i
        ));
        object(&format!(
            "<< /Length {} >>\nstream\n{commands}endstream",
            commands.len()
        ));
    }
    let xref = out.len();
    let size = offsets.len() + 1;
    writeln!(out, "xref\n0 {size}\n0000000000 65535 f ").unwrap();
    for offset in offsets {
        writeln!(out, "{offset:010} 00000 n ").unwrap();
    }
    writeln!(
        out,
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
    )
    .unwrap();
    out
}
