use std::fmt::Write;

use super::Packet;
use crate::analysis::display::format_protocol_value;
use rscapy_fields::value::FieldValue;

const MAX_TEMPLATE: usize = 8192;
const MAX_OUTPUT: usize = 65536;
const MAX_DEPTH: usize = 16;
const MAX_WIDTH: usize = 1024;

impl Packet {
    /// Format public fields using a bounded subset of Scapy's `sprintf` grammar.
    /// Layer numbers in templates start at one, unlike `getlayer_nth`.
    pub fn sprintf(&self, template: &str) -> Result<String, String> {
        self.format_fields(template, None)
    }

    /// Format capture times in UTC, independent of the local timezone. The
    /// raw form returns exact signed Unix seconds with six fractional digits.
    pub fn sprintf_at(&self, template: &str, unix_micros: i64) -> Result<String, String> {
        self.format_fields(template, Some(unix_micros))
    }

    fn format_fields(&self, mut template: &str, time: Option<i64>) -> Result<String, String> {
        if template.len() > MAX_TEMPLATE {
            return Err("sprintf template too long".into());
        }
        let mut output = String::new();
        let mut parents = Vec::new();
        let mut active = true;
        while !template.is_empty() {
            let n = template.find(['%', '{', '}']).unwrap_or(template.len());
            if active {
                output.push_str(&template[..n]);
            }
            template = &template[n..];
            if let Some(rest) = template.strip_prefix('{') {
                if parents.len() == MAX_DEPTH {
                    return Err("sprintf nesting limit exceeded".into());
                }
                let (condition, body) = rest.split_once(':').ok_or("Missing condition colon")?;
                let name = condition.strip_prefix('!').unwrap_or(condition);
                validate_name(name)?;
                parents.push(active);
                active = active && self.haslayer(name) != condition.starts_with('!');
                template = body;
            } else if let Some(rest) = template.strip_prefix('}') {
                active = parents.pop().ok_or("Unmatched closing brace")?;
                template = rest;
            } else if let Some(rest) = template.strip_prefix('%') {
                let escape = match rest.as_bytes().first() {
                    Some(b'%') => Some('%'),
                    Some(b'(') => Some('{'),
                    Some(b')') => Some('}'),
                    _ => None,
                };
                if let Some(ch) = escape {
                    if active {
                        output.push(ch);
                    }
                    template = &rest[1..];
                } else {
                    let (token, tail) = rest.split_once('%').ok_or("Unterminated sprintf field")?;
                    if active {
                        output.push_str(&self.format_token(token, time)?);
                    }
                    template = tail;
                }
            }
            if output.len() > MAX_OUTPUT {
                return Err("sprintf output limit exceeded".into());
            }
        }
        if !parents.is_empty() {
            return Err("Unclosed sprintf condition".into());
        }
        Ok(output)
    }

    fn format_token(&self, token: &str, time: Option<i64>) -> Result<String, String> {
        let (spec, selector) = token.split_once(',').unwrap_or(("", token));
        let format = Format::parse(spec)?;
        let (target, field) = selector.split_once('.').unwrap_or(("", selector));
        validate_name(field)?;
        let start = if target.is_empty() {
            0
        } else {
            let (name, number) = target.split_once(':').unwrap_or((target, "1"));
            validate_name(name)?;
            let occurrence = number
                .parse::<usize>()
                .map_err(|_| "Invalid layer number")?;
            let Some(index) = self.layer_index(
                name,
                occurrence
                    .checked_sub(1)
                    .ok_or("Layer numbers start at one")?,
            ) else {
                return Ok("??".into());
            };
            index
        };
        if let ("time", Some(micros)) = (field, time) {
            if format.kind != 's' {
                return Err("Expected string time format".into());
            }
            let text = if format.raw {
                let sign = if micros < 0 { "-" } else { "" };
                let magnitude = micros.unsigned_abs();
                format!(
                    "{sign}{}.{:06}",
                    magnitude / 1_000_000,
                    magnitude % 1_000_000
                )
            } else {
                let seconds = micros.div_euclid(1_000_000).rem_euclid(86400);
                format!(
                    "{:02}:{:02}:{:02}.{:06}",
                    seconds / 3600,
                    seconds / 60 % 60,
                    seconds % 60,
                    micros.rem_euclid(1_000_000)
                )
            };
            return Ok(format.pad(text));
        }
        // Search inward from the selected layer without cloning packet snapshots.
        for layer in &self.layers[start..] {
            if let Some(value) = layer.getfieldval(field) {
                return format.render(layer.protocol.as_str(), field, value);
            }
        }
        if field == "load" && !self.payload.is_empty() {
            if format.kind != 's' {
                return Err("Expected numeric field".into());
            }
            return Ok(format.pad(raw_repr(&self.payload)?));
        }
        Ok("??".into())
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("Invalid sprintf name".into());
    }
    Ok(())
}

struct Format {
    kind: char,
    width: usize,
    left: bool,
    zero: bool,
    raw: bool,
}

impl Format {
    fn parse(spec: &str) -> Result<Self, String> {
        let raw = spec.ends_with('r');
        let spec = spec.strip_suffix('r').unwrap_or(spec);
        let mut chars = spec.chars();
        let kind = chars.next_back().unwrap_or('s');
        if !matches!(kind, 's' | 'd' | 'u' | 'o' | 'x' | 'X') {
            return Err("Unsupported sprintf format".into());
        }
        let prefix = chars.as_str();
        let left = prefix.starts_with('-');
        let digits = prefix.strip_prefix('-').unwrap_or(prefix);
        let width = if digits.is_empty() {
            0
        } else {
            digits
                .parse::<usize>()
                .map_err(|_| "Invalid sprintf width")?
        };
        if width > MAX_WIDTH {
            return Err("sprintf width limit exceeded".into());
        }
        Ok(Self {
            kind,
            width,
            left,
            zero: digits.starts_with('0'),
            raw,
        })
    }

    fn pad(&self, text: String) -> String {
        let width = self.width;
        if width == 0 {
            text
        } else if self.left {
            format!("{text:<width$}")
        } else if self.zero && self.kind != 's' {
            format!("{text:0>width$}")
        } else {
            format!("{text:>width$}")
        }
    }

    fn render(&self, protocol: &str, field: &str, value: &FieldValue) -> Result<String, String> {
        let text = match value {
            FieldValue::Unsigned(n) => match self.kind {
                'o' => format!("{n:o}"),
                'x' => format!("{n:x}"),
                'X' => format!("{n:X}"),
                's' if !self.raw => match (protocol, field, *n) {
                    ("ipv4", "protocol" | "proto", 1) => "icmp".into(),
                    ("ipv4", "protocol" | "proto", 6) => "tcp".into(),
                    ("ipv4", "protocol" | "proto", 17) => "udp".into(),
                    (_, "chksum" | "checksum", _) => format!("0x{n:x}"),
                    _ => n.to_string(),
                },
                _ => n.to_string(),
            },
            _ if self.kind == 's' => format_protocol_value(protocol, field, value),
            _ => return Err("Expected unsigned numeric field".into()),
        };
        Ok(self.pad(text))
    }
}

fn raw_repr(data: &[u8]) -> Result<String, String> {
    let mut output = String::from("b'");
    for &byte in data {
        match byte {
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            b'\\' | b'\'' => {
                output.push('\\');
                output.push(char::from(byte));
            }
            32..=126 => output.push(char::from(byte)),
            _ => {
                let _ = write!(output, "\\x{byte:02x}");
            }
        }
        if output.len() >= MAX_OUTPUT {
            return Err("sprintf output limit exceeded".into());
        }
    }
    output.push('\'');
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_clock_is_exact_across_epoch_and_day_boundaries() {
        let packet = Packet::default();
        assert_eq!(packet.sprintf("%time%").unwrap(), "??");
        for (micros, expected) in [
            (-1, "23:59:59.999999 -0.000001"),
            (-1_250_000, "23:59:58.750000 -1.250000"),
            (0, "00:00:00.000000 0.000000"),
            (86_400_000_001, "00:00:00.000001 86400.000001"),
        ] {
            assert_eq!(
                packet.sprintf_at("%time% %r,time%", micros).unwrap(),
                expected
            );
        }
        assert_eq!(
            packet.sprintf_at("%r,time%", i64::MIN).unwrap(),
            "-9223372036854.775808"
        );
    }

    #[test]
    fn reject_invalid_formats_and_excess_expansion() {
        let packet = Packet::default();
        for template in ["%IP:0.ttl%", "%d,time%", "%1025s,time%", "%r,time", "{IP:"] {
            assert!(packet.sprintf_at(template, 0).is_err(), "{template}");
        }
        let nested = |n| format!("{}x{}", "{!UDP:".repeat(n), "}".repeat(n));
        assert_eq!(packet.sprintf(&nested(MAX_DEPTH)).unwrap(), "x");
        assert!(packet.sprintf(&nested(MAX_DEPTH + 1)).is_err());
        let full = "%1024s,time%".repeat(MAX_OUTPUT / MAX_WIDTH);
        assert_eq!(packet.sprintf_at(&full, 0).unwrap().len(), MAX_OUTPUT);
        assert!(packet.sprintf_at(&(full + "x"), 0).is_err());
        assert!(packet.sprintf(&"x".repeat(MAX_TEMPLATE + 1)).is_err());
    }
}
