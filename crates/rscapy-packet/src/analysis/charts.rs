//! Bounded offline charts. No reassembly, serialization or payload inspection.
use crate::payload::{Packet, protocol_id};
use rscapy_fields::value::FieldValue;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const MAX_BINS: usize = 64;
const COLORS: [&str; 8] = [
    "#8be9fd", "#ff79c6", "#50fa7b", "#ffb86c", "#bd93f9", "#f1fa8c", "#ff5555", "#f8f8f2",
];

/// Parallel capture metadata in packet order. Only bandwidth requires ordered times.
#[derive(Debug)]
pub struct Chart<'a> {
    packets: &'a [Packet],
    lengths: &'a [usize],
    times_micros: &'a [i64],
}

struct Series {
    label: String,
    values: Vec<Option<f64>>,
}

impl<'a> Chart<'a> {
    pub fn new(
        packets: &'a [Packet],
        lengths: &'a [usize],
        times_micros: &'a [i64],
    ) -> Result<Self, String> {
        if packets.len() > 32 || packets.iter().any(|p| p.layers.len() > 128) {
            return Err("Charts support up to 32 packets and 128 headers per packet".into());
        }
        if lengths.len() != packets.len() || times_micros.len() != packets.len() {
            return Err("Expected one length and timestamp per packet".into());
        }
        Ok(Self {
            packets,
            lengths,
            times_micros,
        })
    }

    fn series(&self, field: &str) -> Result<Series, String> {
        // These identifiers are also used verbatim as text and SVG labels.
        if field.is_empty()
            || field.len() > 64
            || !field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err("Expected a field identifier of 1–64 ASCII characters".into());
        }
        let key = field.to_ascii_lowercase();
        let values = if matches!(
            key.as_str(),
            "length" | "len" | "size" | "packet.length" | "packet.len"
        ) {
            self.lengths.iter().map(|&n| Some(n as f64)).collect()
        } else {
            let (protocol, name) = match key.rsplit_once('.') {
                Some(("", _)) => return Err("Missing protocol name".into()),
                Some((p, name)) => (Some(protocol_id(p)), name),
                None => (None, key.as_str()),
            };
            if name.is_empty() || name.starts_with('_') {
                return Err("Expected a public field name".into());
            }
            self.packets
                .iter()
                .enumerate()
                .map(|(i, packet)| {
                    let value = match &protocol {
                        Some(id) => packet
                            .layers
                            .iter()
                            .find(|l| l.protocol.as_str() == id)
                            .and_then(|l| l.getfieldval(name)),
                        None => packet
                            .layers
                            .iter()
                            .find_map(|l| l.fields.get(name))
                            .or_else(|| packet.layers.iter().find_map(|l| l.getfieldval(name))),
                    };
                    match value {
                        None | Some(FieldValue::Auto | FieldValue::Null) => Ok(None),
                        Some(FieldValue::Unsigned(n)) => Ok(Some(*n as f64)),
                        Some(FieldValue::Signed(n)) => Ok(Some(*n as f64)),
                        Some(FieldValue::Float(n)) if n.is_finite() => Ok(Some(*n)),
                        Some(FieldValue::Boolean(b)) => Ok(Some(u8::from(*b) as f64)),
                        _ => Err(format!("{field} is not finite numeric data at packet {i}")),
                    }
                })
                .collect::<Result<Vec<_>, String>>()?
        };
        if !values.is_empty() && values.iter().all(Option::is_none) {
            return Err(format!("No values for {field} in this capture"));
        }
        Ok(Series {
            label: field.into(),
            values,
        })
    }

    pub fn plot(&self, field: &str, format: &str) -> Result<String, String> {
        lines(
            "Packet plot",
            "packet index",
            &[self.series(field)?],
            format,
        )
    }

    pub fn multiplot(&self, fields: &[&str], format: &str) -> Result<String, String> {
        if !(1..=COLORS.len()).contains(&fields.len()) {
            return Err("Expected 1–8 fields".into());
        }
        let series = fields
            .iter()
            .map(|f| self.series(f))
            .collect::<Result<Vec<_>, _>>()?;
        lines("Packet multiplot", "packet index", &series, format)
    }

    /// First differences retain the destination packet index, including gaps.
    pub fn diffplot(&self, field: &str, format: &str) -> Result<String, String> {
        let mut series = self.series(field)?;
        let mut previous = None;
        for value in &mut series.values {
            let current = *value;
            *value = current.zip(previous).map(|(a, b)| a - b);
            if value.is_some_and(|v| !v.is_finite()) {
                return Err("Difference overflow".into());
            }
            previous = current;
        }
        lines("Adjacent differences", "packet index", &[series], format)
    }

    /// Count packets containing each protocol, not header occurrences.
    pub fn protocols(&self, format: &str) -> Result<String, String> {
        let mut counts = BTreeMap::new();
        for packet in self.packets {
            for id in packet.layers().collect::<BTreeSet<_>>() {
                *counts.entry(id).or_insert(0) += 1;
                if counts.len() > MAX_BINS {
                    return Err("More than 64 protocols".into());
                }
            }
        }
        let mut rows: Vec<_> = counts
            .into_iter()
            .map(|(id, n)| (id.to_owned(), n))
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.1));
        bars(
            "Protocol distribution",
            "packets containing each protocol",
            &rows,
            format,
        )
    }

    /// Zero-based inclusive byte ranges. Retain empty bins between observations.
    pub fn histogram(&self, bin_width: usize, format: &str) -> Result<String, String> {
        if bin_width == 0 {
            return Err("Bin width must be positive".into());
        }
        let mut counts = Vec::new();
        for &length in self.lengths {
            let index = length / bin_width;
            if index >= MAX_BINS {
                return Err("Histogram exceeds 64 bins; increase bin width".into());
            }
            counts.resize(counts.len().max(index + 1), 0);
            counts[index] += 1;
        }
        let rows: Vec<_> = counts
            .into_iter()
            .enumerate()
            .map(|(i, n)| {
                let start = i * bin_width;
                let end = start.saturating_add(bin_width - 1);
                (format!("{start}-{end}"), n)
            })
            .collect();
        bars(
            "Packet size histogram",
            "bytes / packet count",
            &rows,
            format,
        )
    }

    /// Full, half-open intervals anchored to the first timestamp, including the last bin.
    pub fn bandwidth(&self, interval_ms: u64, format: &str) -> Result<String, String> {
        let width = interval_ms
            .checked_mul(1000)
            .filter(|&v| v != 0)
            .ok_or("Invalid bandwidth interval in milliseconds")?;
        let mut bins = Vec::<(u128, usize)>::new();
        if let Some(&first) = self.times_micros.first() {
            let mut last = first;
            for (&time, &length) in self.times_micros.iter().zip(self.lengths) {
                if time < last {
                    return Err("Bandwidth requires nondecreasing timestamps".into());
                }
                last = time;
                let index = time.abs_diff(first) / width;
                if index >= MAX_BINS as u64 {
                    return Err("Bandwidth exceeds 64 bins; increase interval".into());
                }
                bins.resize(index as usize + 1, (0, 0));
                let bin = &mut bins[index as usize];
                bin.0 += length as u128;
                bin.1 += 1;
            }
        }
        let rate = |n: f64| Some(n * 1000.0 / interval_ms as f64);
        let bytes = Series {
            label: "bytes/s".into(),
            values: bins.iter().map(|b| rate(b.0 as f64)).collect(),
        };
        let packets = Series {
            label: "packets/s".into(),
            values: bins.iter().map(|b| rate(b.1 as f64)).collect(),
        };
        lines(
            "Bandwidth",
            &format!("interval index · {interval_ms} ms from first packet"),
            &[bytes, packets],
            format,
        )
    }
}

fn document(title: &str, subtitle: &str, height: usize) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="960" height="{height}" viewBox="0 0 960 {height}" role="img">
<title>{title}</title><rect width="100%" height="100%" fill="#282a36"/>
<g font-family="DejaVu Sans Mono, Liberation Mono, Courier New, monospace" font-size="13" fill="#f8f8f2">
<rect x="28" y="23" width="5" height="44" rx="2" fill="#bd93f9"/>
<text x="48" y="41" font-size="22" font-weight="bold">{title}</text>
<text x="48" y="64" fill="#bdc6e5">{subtitle}</text>
"##
    )
}

fn bars(title: &str, unit: &str, rows: &[(String, usize)], format: &str) -> Result<String, String> {
    let peak = rows.iter().map(|r| r.1).max().unwrap_or(1);
    let longest = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    match format {
        "text" => {
            let mut out = format!("{title} · {unit}\n");
            if rows.is_empty() {
                out.push_str("No observations\n");
            }
            for (label, n) in rows {
                writeln!(
                    out,
                    "{label:longest$}  {n:>2}  {}",
                    "█".repeat((32 * n).div_ceil(peak))
                )
                .unwrap();
            }
            Ok(out)
        }
        "svg" => {
            let mut out = document(title, unit, 110 + rows.len().max(1) * 38);
            if rows.is_empty() {
                out.push_str(r#"<text x="48" y="108">No observations</text>"#);
            }
            let x = 56 + 8 * longest.clamp(12, 44);
            for (i, (label, n)) in rows.iter().enumerate() {
                let y = 84 + i * 38;
                let color = COLORS[i % COLORS.len()];
                let track = 875 - x;
                let width = track * n / peak;
                let short = if label.len() > 44 {
                    format!("{}…", &label[..43])
                } else {
                    label.clone()
                };
                writeln!(out,r##"<g transform="translate(0 {y})"><title>{label}: {n}</title>
<text x="32" y="18">{short}</text><rect x="{x}" width="{track}" height="24" rx="5" fill="#44475a"/>
<rect x="{x}" width="{width}" height="24" rx="5" fill="{color}"/><text x="920" y="18" text-anchor="end">{n}</text></g>"##).unwrap();
            }
            out.push_str("</g></svg>");
            Ok(out)
        }
        _ => Err("Expected svg or text".into()),
    }
}

fn number(n: f64) -> String {
    if n != 0.0 && !(0.001..1e9).contains(&n.abs()) {
        return format!("{n:.4e}");
    }
    format!("{n:.4}")
        .trim_end_matches('0')
        .trim_end_matches('.')
        .into()
}

fn lines(title: &str, axis: &str, series: &[Series], format: &str) -> Result<String, String> {
    let mut out = match format {
        "svg" => document(title, axis, 92 + series.len() * 216),
        "text" => format!("{title} · {axis}\n"),
        _ => return Err("Expected svg or text".into()),
    };
    for (i, Series { label, values }) in series.iter().enumerate() {
        let mut observed = values.iter().flatten().copied();
        let first = observed.next().unwrap_or_default();
        let (lo, hi) = observed.fold((first, first), |(lo, hi), v| (lo.min(v), hi.max(v)));
        let missing = values.iter().filter(|v| v.is_none()).count();
        // Avoid overflowing the range for opposite-sign finite extremes.
        let scale = |v: f64| {
            if lo == hi {
                0.5
            } else if (hi - lo).is_finite() {
                (v - lo) / (hi - lo)
            } else {
                (v / 2.0 - lo / 2.0) / (hi / 2.0 - lo / 2.0)
            }
        };
        let heading = format!(
            "{label} · {} samples · {missing} missing",
            values.len() - missing
        );
        if format == "text" {
            let spark: String = values
                .iter()
                .map(|v| {
                    v.map_or('·', |n| {
                        ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][(scale(n) * 7.0).round() as usize]
                    })
                })
                .collect();
            writeln!(out, "{heading}  {spark}").unwrap();
            let samples: Vec<_> = values
                .iter()
                .map(|v| v.map_or_else(|| "NA".into(), |n| n.to_string()))
                .collect();
            writeln!(out, "{}", samples.join(" ")).unwrap();
            continue;
        }
        let color = COLORS[i];
        let y = 84 + i * 216;
        writeln!(out,r##"<g transform="translate(0 {y})"><rect x="24" width="912" height="202" rx="12" fill="#21222c"/>
<text x="44" y="28" fill="{color}" font-size="15">{heading}</text>"##).unwrap();
        if missing == values.len() {
            out.push_str(r#"<text x="440" y="108">No samples</text></g>"#);
            continue;
        }
        for (y, n) in [(52, hi), (108, lo / 2.0 + hi / 2.0), (164, lo)] {
            if lo == hi && y != 108 {
                continue;
            }
            writeln!(out,r##"<path d="M160 {y}H910" stroke="#44475a"/><text x="146" y="{}" text-anchor="end" fill="#bdc6e5">{}</text>"##,y+4,number(n)).unwrap();
        }
        let mut previous = None;
        let step = values.len().div_ceil(10);
        for (j, value) in values.iter().enumerate() {
            let x = if values.len() == 1 {
                535.0
            } else {
                160.0 + 750.0 * j as f64 / (values.len() - 1) as f64
            };
            if j % step == 0 {
                writeln!(
                    out,
                    r##"<text x="{x:.2}" y="189" text-anchor="middle" fill="#bdc6e5">{j}</text>"##
                )
                .unwrap();
            }
            let Some(v) = value else {
                writeln!(out,r##"<text x="{x:.2}" y="113" text-anchor="middle" fill="#ffb86c"><title>{j}: missing</title>×</text>"##).unwrap();
                previous = None;
                continue;
            };
            let y = 164.0 - 112.0 * scale(*v);
            if let Some((px, py)) = previous {
                writeln!(out,r#"<line x1="{px:.2}" y1="{py:.2}" x2="{x:.2}" y2="{y:.2}" stroke="{color}" stroke-width="2.5"/>"#).unwrap();
            }
            writeln!(out,r#"<circle cx="{x:.2}" cy="{y:.2}" r="4" fill="{color}"><title>{j}: {v}</title></circle>"#).unwrap();
            previous = Some((x, y));
        }
        out.push_str("</g>");
    }
    if format == "svg" {
        out.push_str("</g></svg>");
    }
    Ok(out)
}
