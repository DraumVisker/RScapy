use crate::interactive_runtime::MAX_OUTPUT;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rhai::{Blob, Engine, EvalAltResult, INT};
use rscapy_core::checksum::fletcher16;
use rscapy_fields::value::Fields;
use rscapy_packet::standard::catalog::Catalog;
use std::fmt::Write;

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;
const LIMIT: usize = 65535;

fn checkbytes(data: &[u8], offset: INT) -> Result<Blob> {
    let at = usize::try_from(offset).map_err(|_| "Negative checkbyte offset")?;
    if at.checked_add(2).is_none_or(|end| end > data.len()) {
        return Err("Two checkbyte slots required".into());
    }
    let mut buffer = data.to_vec();
    buffer[at..at + 2].fill(0);
    let [b, a] = fletcher16(&buffer).to_be_bytes();
    // Solve both Fletcher sums modulo 255, representing zero by 255.
    let x = ((buffer.len() - at - 1) * usize::from(a) + 255 - usize::from(b)) % 255;
    let y = (510 - usize::from(a) - x) % 255;
    Ok([x, y].map(|v| if v == 0 { 255 } else { v as u8 }).to_vec())
}

fn import_hexcap(input: &str) -> Result<Blob> {
    if input.len() > MAX_OUTPUT || !input.is_ascii() {
        return Err("Expected bounded ASCII hex dump".into());
    }
    let mut bytes = Vec::new();
    for row in input.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let (prefix, body) = row
            .split_once(char::is_whitespace)
            .ok_or("Missing dump data")?;
        let offset = prefix
            .trim_end_matches(':')
            .strip_prefix("0x")
            .unwrap_or(prefix.trim_end_matches(':'));
        if !offset.bytes().all(|v| v.is_ascii_hexdigit())
            || usize::from_str_radix(offset, 16).ok() != Some(bytes.len())
        {
            return Err("Expected consecutive hexadecimal offsets starting at zero".into());
        }
        let body = body.trim_start();
        let hex = if let Some((hex, ascii)) = body.split_once('|') {
            if !ascii.ends_with('|') {
                return Err("Unterminated ASCII column".into());
            }
            hex
        } else {
            body.split_once("  ").map_or(body, |(hex, _)| hex)
        };
        let start = bytes.len();
        for word in hex.split_ascii_whitespace() {
            if !matches!(word.len(), 2 | 4) || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Expected hex bytes or 16-bit words".into());
            }
            for i in (0..word.len()).step_by(2) {
                if bytes.len() >= LIMIT || bytes.len() - start >= 16 {
                    return Err("Hex dump size exceeded".into());
                }
                bytes
                    .push(u8::from_str_radix(&word[i..i + 2], 16).map_err(|_| "Invalid hex byte")?);
            }
        }
        if bytes.len() == start {
            return Err("Empty dump line".into());
        }
    }
    Ok(bytes)
}

fn valid_label(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label
            .split([' ', '-'])
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric()))
}
fn der2pem(data: &mut Blob, label: &str) -> Result<String> {
    if data.is_empty() || data.len() > LIMIT || !valid_label(label) {
        return Err("Invalid PEM label or input length".into());
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in data.chunks(48) {
        STANDARD.encode_string(chunk, &mut out);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    Ok(out)
}
fn pem2der(text: &str) -> Result<Blob> {
    if text.len() > MAX_OUTPUT || !text.is_ascii() {
        return Err("Expected a single ASCII PEM block".into());
    }
    let mut lines = text.trim().lines();
    let label = lines
        .next()
        .and_then(|l| l.strip_prefix("-----BEGIN "))
        .and_then(|l| l.strip_suffix("-----"))
        .filter(|l| valid_label(l))
        .ok_or("Invalid PEM header")?;
    if lines.next_back() != Some(format!("-----END {label}-----").as_str()) {
        return Err("Mismatched PEM footer".into());
    }
    let payload = lines.map(str::trim).collect::<String>();
    let out = STANDARD.decode(payload).map_err(|_| "Invalid PEM base64")?;
    if out.is_empty() || out.len() > LIMIT {
        return Err("Invalid PEM payload length".into());
    }
    Ok(out)
}

fn explore(query: &str) -> Result<String> {
    if query.len() > 128 {
        return Err("Protocol search too long".into());
    }
    let query = query.to_lowercase();
    let mut output = String::new();
    for p in Catalog::current()?.registry.list() {
        let line = format!("{} | {}", p.id, p.name);
        if line.to_lowercase().contains(&query) {
            if output.len() + line.len() + 1 > MAX_OUTPUT {
                return Err("Protocol list too long".into());
            }
            let _ = writeln!(output, "{line}");
        }
    }
    Ok(output)
}
fn rfc(name: &str) -> Result<String> {
    let catalog = Catalog::current()?;
    let info = catalog.protocol_metadata(name)?;
    let codec = catalog.registry.get(&info.id).map_err(|e| e.to_string())?;
    let mut output = format!(
        "{} | {}\nBit range (inclusive) | Field\n",
        info.id, info.name
    );
    let empty = Fields::new();
    for field in &info.fields {
        let range = match codec.field_span(&field.name, &empty) {
            Some(span) if span.bit_length > 0 => format!(
                "{}..{}",
                span.bit_offset,
                span.bit_offset + span.bit_length - 1
            ),
            _ => "dynamic/unknown".into(),
        };
        let _ = writeln!(output, "{range:>21} | {}", field.name);
        if output.len() > MAX_OUTPUT {
            return Err("Field layout exceeds output limit".into());
        }
    }
    Ok(output)
}

fn corrupt(data: &[u8], bits: bool, count: INT) -> Result<Blob> {
    let total = data.len() * if bits { 8 } else { 1 };
    let count = usize::try_from(count).map_err(|_| "Negative mutation count")?;
    if count > total {
        return Err("Mutation count exceeds input".into());
    }
    let mut out = data.to_vec();
    if count == 0 {
        return Ok(out);
    }
    // Sample without replacement so the requested number of changes is exact.
    let mut positions: Vec<_> = (0..total).collect();
    for i in 0..count {
        positions.swap(i, fastrand::usize(i..total));
        let pos = positions[i];
        if bits {
            out[pos / 8] ^= 1 << (pos % 8);
        } else {
            out[pos] ^= fastrand::u8(1..=255);
        }
    }
    Ok(out)
}
pub(crate) fn register_bytes<T: Clone + Send + Sync + 'static>(
    engine: &mut Engine,
    bytes: fn(&T) -> Result<std::borrow::Cow<'_, [u8]>>,
) {
    engine.register_fn("fletcher16_checksum", move |v: &mut T| -> Result<INT> {
        Ok(fletcher16(&bytes(v)?).into())
    });
    engine.register_fn("fletcher16_checkbytes", move |v: &mut T, offset: INT| {
        checkbytes(&bytes(v)?, offset)
    });
    for (name, bits) in [("corrupt_bits", true), ("corrupt_bytes", false)] {
        engine.register_fn(name, move |v: &mut T, n: INT| corrupt(&bytes(v)?, bits, n));
        engine.register_fn(name, move |v: &mut T, p: rhai::FLOAT| -> Result<Blob> {
            if !(0.0..=1.0).contains(&p) {
                return Err("Expected a fraction between 0 and 1".into());
            }
            let data = bytes(v)?;
            let units = data.len() * if bits { 8 } else { 1 };
            let n = if units == 0 || p == 0.0 {
                0
            } else {
                ((units as rhai::FLOAT * p) as INT).max(1)
            };
            corrupt(&data, bits, n)
        });
        engine.register_fn(name, move |v: &mut T| -> Result<Blob> {
            let data = bytes(v)?;
            corrupt(&data, bits, INT::from(!data.is_empty()))
        });
    }
}
pub(crate) fn register(engine: &mut Engine) {
    engine.register_fn("explore", || explore(""));
    engine.register_fn("explore", explore);
    engine.register_fn("rfc", rfc);
    engine.register_fn("import_hexcap", import_hexcap);
    engine.register_fn("der2pem", |data: &mut Blob| der2pem(data, "CERTIFICATE"));
    engine.register_fn("der2pem", der2pem);
    engine.register_fn("pem2der", pem2der);
}
