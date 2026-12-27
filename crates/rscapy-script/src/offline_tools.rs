use crate::interactive_runtime::MAX_OUTPUT;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rhai::{Blob, Engine, EvalAltResult, INT};
use rscapy_core::checksum::fletcher16;
use rscapy_fields::value::Fields;
use rscapy_packet::standard::catalog::Catalog;
use std::fmt::Write;

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;
const LIMIT: usize = 65535;

pub(crate) fn checkbytes(data: &[u8], offset: INT, extend: bool) -> Result<Blob> {
    let at = usize::try_from(offset).map_err(|_| "Negative checkbyte offset")?;
    if at > data.len() || at > LIMIT - 2 || (!extend && at + 2 > data.len()) {
        return Err("Two checkbyte slots required within the packet limit".into());
    }
    let mut buffer = data.to_vec();
    // Scapy also permits a partial or empty slot at the end of the buffer.
    buffer.resize(buffer.len().max(at + 2), 0);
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
    for row in input.lines().map(str::trim_start).filter(|s| !s.is_empty()) {
        let (prefix, body) = row
            .split_once(char::is_whitespace)
            .ok_or("Missing dump data")?;
        let prefix = prefix.strip_suffix(':').unwrap_or(prefix);
        let offset = prefix
            .strip_prefix("0x")
            .or_else(|| prefix.strip_prefix("0X"))
            .unwrap_or(prefix);
        if !offset.bytes().all(|v| v.is_ascii_hexdigit())
            || usize::from_str_radix(offset, 16).ok() != Some(bytes.len())
        {
            return Err("Expected consecutive hexadecimal offsets starting at zero".into());
        }
        let body = body.trim_start();
        let mut rest = body;
        let start = bytes.len();
        while !rest.is_empty() {
            let token = rest.trim_start();
            if token.is_empty() {
                break;
            }
            let gap = rest.len() - token.len();
            // Scapy and tcpdump pad an unquoted preview; RScapy wraps it in bars.
            // A grouping gap alone is not evidence that the hex data has ended.
            if bytes.len() > start && (gap >= 2 || rest.starts_with('\t') || token.starts_with('|'))
            {
                let preview: String = bytes[start..]
                    .iter()
                    .map(|&b| {
                        if (32..=126).contains(&b) {
                            char::from(b)
                        } else {
                            '.'
                        }
                    })
                    .collect();
                let suffix = token.trim_end();
                // Prefer data for ambiguous short hex groups outside the padded preview column.
                let looks_hex = suffix.split_ascii_whitespace().all(|part| {
                    matches!(part.len(), 2 | 4) && part.bytes().all(|b| b.is_ascii_hexdigit())
                });
                let column = body.len() - token.len();
                if (suffix == preview.trim() && (!looks_hex || column >= 40))
                    || suffix.strip_prefix('|').and_then(|s| s.strip_suffix('|'))
                        == Some(preview.as_str())
                {
                    break;
                }
            }
            let end = token.find(char::is_whitespace).unwrap_or(token.len());
            let (word, tail) = token.split_at(end);
            rest = tail;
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
pub(crate) fn encode_pem(data: &[u8], label: &str, allow_empty: bool) -> Result<String> {
    if (!allow_empty && data.is_empty()) || data.len() > LIMIT || !valid_label(label) {
        return Err("Invalid PEM label or input length".into());
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    if data.is_empty() {
        out.push('\n');
    }
    for chunk in data.chunks(48) {
        STANDARD.encode_string(chunk, &mut out);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    Ok(out)
}
pub(crate) fn decode_pem(text: &str, allow_empty: bool) -> Result<Blob> {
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
    if (!allow_empty && out.is_empty()) || out.len() > LIMIT {
        return Err("Invalid PEM payload length".into());
    }
    Ok(out)
}

pub(crate) fn explore(query: &str) -> Result<String> {
    if query.len() > 128 {
        return Err("Protocol search too long".into());
    }
    let query = query.trim().to_lowercase();
    let catalog = Catalog::current()?;
    let exact = catalog.protocol_metadata(&query).ok();
    let mut output = String::new();
    let mut protocols = catalog.registry.list();
    protocols.sort_by(|a, b| a.id.cmp(&b.id));
    for p in protocols {
        let detail = exact.as_ref().is_some_and(|info| info.id == p.id);
        if !detail && !p.id.as_str().contains(&query) && !p.name.to_lowercase().contains(&query) {
            continue;
        }
        let _ = writeln!(output, "{} | {} | {} fields", p.id, p.name, p.fields.len());
        if detail {
            let _ = writeln!(output, "  {}", p.description);
            for field in &p.fields {
                let width = field
                    .bit_width
                    .map_or_else(|| "variable/unknown".into(), |n| format!("{n} bits"));
                let _ = writeln!(output, "  {} | {:?} | {width}", field.name, field.kind);
                if output.len() > MAX_OUTPUT {
                    return Err("Protocol details too long".into());
                }
            }
            for reference in &p.references {
                let _ = writeln!(output, "  Reference: {reference}");
            }
        }
        if output.len() > MAX_OUTPUT {
            return Err("Protocol list too long".into());
        }
    }
    Ok(output)
}
fn rfc(name: &str) -> Result<String> {
    let catalog = Catalog::current()?;
    let info = catalog.protocol_metadata(name.trim())?;
    let codec = catalog.registry.get(&info.id).map_err(|e| e.to_string())?;
    let mut output = format!(
        "{} | {}\nBit range (inclusive) | Field\n",
        info.id, info.name
    );
    let mut diagram = String::from(
        "\nBit base | 0         1         2         3\n         | 01234567890123456789012345678901\n",
    );
    let empty = Fields::new();
    for field in &info.fields {
        let range = match codec.field_span(&field.name, &empty) {
            Some(span) if span.bit_length > 0 => {
                let last = span
                    .bit_offset
                    .checked_add(span.bit_length - 1)
                    .ok_or("Field range overflow")?;
                // Separate tracks preserve overlapping fields and leave gaps unassigned.
                for word in span.bit_offset / 32..=last / 32 {
                    let base = word * 32;
                    let mut track = [' '; 32];
                    track[span.bit_offset.saturating_sub(base)..=(last - base).min(31)].fill('#');
                    let _ = writeln!(
                        diagram,
                        "{base:>8} | {} | {}",
                        track.iter().collect::<String>(),
                        field.name
                    );
                    if diagram.len() > MAX_OUTPUT {
                        return Err("Field diagram exceeds output limit".into());
                    }
                }
                format!("{}..{last}", span.bit_offset)
            }
            _ => "dynamic/unknown".into(),
        };
        let _ = writeln!(output, "{range:>21} | {}", field.name);
        if output.len() + diagram.len() > MAX_OUTPUT {
            return Err("Field layout exceeds output limit".into());
        }
    }
    output.push_str(&diagram);
    Ok(output)
}

fn corrupt(data: &[u8], bits: bool, count: INT, mut rng: fastrand::Rng) -> Result<Blob> {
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
        positions.swap(i, rng.usize(i..total));
        let pos = positions[i];
        if bits {
            out[pos / 8] ^= 1 << (pos % 8);
        } else {
            out[pos] ^= rng.u8(1..=255);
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
        checkbytes(&bytes(v)?, offset, false)
    });
    for (name, bits) in [("corrupt_bits", true), ("corrupt_bytes", false)] {
        engine.register_fn(name, move |v: &mut T, n: INT, seed: INT| {
            corrupt(&bytes(v)?, bits, n, fastrand::Rng::with_seed(seed as u64))
        });
        engine.register_fn(name, move |v: &mut T, n: INT| {
            corrupt(&bytes(v)?, bits, n, fastrand::Rng::new())
        });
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
            corrupt(&data, bits, n, fastrand::Rng::new())
        });
        engine.register_fn(name, move |v: &mut T| -> Result<Blob> {
            let data = bytes(v)?;
            corrupt(
                &data,
                bits,
                INT::from(!data.is_empty()),
                fastrand::Rng::new(),
            )
        });
    }
}
pub(crate) fn register(engine: &mut Engine) {
    engine.register_fn("explore", || explore(""));
    engine.register_fn("explore", explore);
    engine.register_fn("rfc", rfc);
    engine.register_fn("import_hexcap", import_hexcap);
    register_pem(engine, false);
}

pub(crate) fn register_pem(engine: &mut Engine, scapy: bool) {
    let default = if scapy { "UNKNOWN" } else { "CERTIFICATE" };
    engine.register_fn("der2pem", move |data: &mut Blob| {
        encode_pem(data, default, scapy)
    });
    engine.register_fn("der2pem", move |data: &mut Blob, label: &str| {
        encode_pem(data, label, scapy)
    });
    engine.register_fn("pem2der", move |text: &str| decode_pem(text, scapy));
    engine.register_fn("pem2der", move |data: &mut Blob| {
        decode_pem(
            std::str::from_utf8(data).map_err(|_| "Expected ASCII PEM bytes")?,
            scapy,
        )
    });
}
