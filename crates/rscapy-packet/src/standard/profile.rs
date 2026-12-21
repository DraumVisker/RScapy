//! Version 1 catalog profiles are UTF-8, tab-separated, one record per line.
//! The header is `rscapy-profile<TAB>1`. Record columns are:
//! - `alias name target`
//! - `link number target`
//! - `layer parent field value child`
//! - `udp source destination protocol`
//!
//! Numbers are unsigned decimal; `*` means any UDP port. Fields must be
//! nonempty and contain no control characters. Maximum size: 1 MiB, 8192
//! records excluding the header, and 1024 bytes per record excluding EOL.

use super::catalog::{Catalog, UdpBinding};

const HEADER: &str = "rscapy-profile\t1";
pub const MAX_BYTES: usize = 1 << 20;
const MAX_RECORDS: usize = 8192;
const MAX_LINE: usize = 1024;

fn check_field(field: &str) -> Result<(), String> {
    if field.is_empty() || field.len() > MAX_LINE || field.chars().any(char::is_control) {
        return Err("Invalid profile field".into());
    }
    Ok(())
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Expected unsigned decimal number".into());
    }
    text.parse().map_err(|_| "Number out of range".into())
}

fn port(text: &str) -> Result<Option<u16>, String> {
    if text == "*" {
        Ok(None)
    } else {
        number(text).map(Some)
    }
}

impl Catalog {
    /// Export only mappings, in key order except for UDP, where registration
    /// order preserves the precedence of overlapping bindings.
    pub fn export_profile(&self) -> Result<String, String> {
        let mut text = format!("{HEADER}\n");
        let mut count = 0;
        let mut append = |line: String| -> Result<(), String> {
            if count >= MAX_RECORDS
                || line.len() > MAX_LINE
                || text.len() + line.len() + 1 > MAX_BYTES
            {
                return Err("Profile size or record limit exceeded".into());
            }
            count += 1;
            text.push_str(&line);
            text.push('\n');
            Ok(())
        };
        for (alias, target) in self.aliases() {
            append(format!("alias\t{alias}\t{target}"))?;
        }
        for (link, target) in self.link_types().custom() {
            append(format!("link\t{link}\t{target}"))?;
        }
        for (key, child) in self.bindings.iter() {
            check_field(&key.field)?;
            append(format!(
                "layer\t{}\t{}\t{}\t{child}",
                key.parent, key.field, key.value
            ))?;
        }
        let show = |p: Option<u16>| p.map_or_else(|| "*".to_owned(), |v| v.to_string());
        for binding in self.udp_bindings() {
            append(format!(
                "udp\t{}\t{}\t{}",
                show(binding.source),
                show(binding.destination),
                binding.protocol
            ))?;
        }
        Ok(text)
    }

    /// Merge mappings into this catalog atomically. Required codecs must
    /// already be registered. Dependencies and resource limits are unchanged.
    pub fn apply_profile(&mut self, text: &str) -> Result<(), String> {
        if text.len() > MAX_BYTES {
            return Err("Profile byte limit exceeded".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err("Invalid or unsupported profile header".into());
        }
        let mut next = self.clone();
        for (index, line) in lines.enumerate() {
            if index >= MAX_RECORDS || line.len() > MAX_LINE {
                return Err("Profile record or line limit exceeded".into());
            }
            next.apply_profile_record(line)
                .map_err(|e| format!("Profile line {}: {e}", index + 2))?;
        }
        next.validate_configuration()?;
        *self = next;
        Ok(())
    }

    fn apply_profile_record(&mut self, line: &str) -> Result<(), String> {
        let fields: Vec<_> = line.splitn(6, '\t').collect();
        for field in &fields {
            check_field(field)?;
        }
        match fields.as_slice() {
            ["alias", name, target] => self.register_alias(name, target),
            ["link", link, target] => self.bind_link_type(number::<u16>(link)?.into(), target),
            ["layer", parent, field, value, child] => {
                self.bind_layer(parent, field, number(value)?, child)
            }
            ["udp", source, destination, protocol] => self.bind_udp(UdpBinding {
                source: port(source)?,
                destination: port(destination)?,
                protocol: self.resolve_id(protocol).map_err(|e| e.to_string())?,
            }),
            _ => Err("Unknown profile record or incorrect column count".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_round_trip_preserves_udp_precedence() {
        let mut source = Catalog::standard().unwrap();
        assert_eq!(source.export_profile().unwrap(), format!("{HEADER}\n"));
        source.register_alias("z_local", "udp").unwrap();
        source.register_alias("a_local", "tcp").unwrap();
        source.bind_link_type(147, "z_local").unwrap();
        source.bind_layer("udp", "dport", 9000, "tcp").unwrap();
        for (protocol, source_port, destination) in
            [("udp", Some(65535), None), ("tcp", None, Some(0))]
        {
            source
                .bind_udp(UdpBinding {
                    protocol: source.resolve_id(protocol).unwrap(),
                    source: source_port,
                    destination,
                })
                .unwrap();
        }
        let text = source.export_profile().unwrap();
        assert_eq!(
            text,
            concat!(
                "rscapy-profile\t1\n",
                "alias\ta_local\ttcp\nalias\tz_local\tudp\n",
                "link\t147\tudp\nlayer\tudp\tdport\t9000\ttcp\n",
                "udp\t65535\t*\tudp\nudp\t*\t0\ttcp\n"
            )
        );
        let mut restored = Catalog::standard().unwrap();
        restored.apply_profile(&text).unwrap();
        assert_eq!(restored.export_profile().unwrap(), text);
    }

    #[test]
    fn invalid_records_roll_back_the_entire_merge() {
        let mut catalog = Catalog::standard().unwrap();
        catalog.register_alias("existing", "udp").unwrap();
        let before = catalog.export_profile().unwrap();
        for bad in [
            "alias\texisting\ttcp",
            "alias\tx\tmissing_codec",
            "link\t1\tudp",
            "link\t65536\tudp",
            "layer\tudp\tdport\t65536\ttcp",
            "udp\t*\t*\tudp",
            "udp\t-1\t0\tudp",
            "udp\t0\t*\tudp\textra",
            "codec\tudp",
            "limits\t1",
            "dependency\tudp",
            "",
            "alias\ta\r\tudp",
        ] {
            let text = format!("{HEADER}\nalias\tfresh\tudp\n{bad}\n");
            assert!(catalog.apply_profile(&text).is_err(), "{bad:?}");
            assert_eq!(catalog.export_profile().unwrap(), before);
        }
    }

    #[test]
    fn rejects_bad_versions_and_excessive_input() {
        let mut catalog = Catalog::standard().unwrap();
        for text in ["", "rscapy-profile\t2", "alias\tfresh\tudp"] {
            assert!(catalog.apply_profile(text).is_err());
        }
        assert!(
            catalog
                .apply_profile(&"x".repeat(MAX_BYTES + 1))
                .unwrap_err()
                .contains("byte limit")
        );
        let oversized = format!("{HEADER}\n{}", "x".repeat(MAX_LINE + 1));
        assert!(
            catalog
                .apply_profile(&oversized)
                .unwrap_err()
                .contains("line limit")
        );
    }

    #[test]
    fn record_limit_applies_in_both_directions() {
        let mut catalog = Catalog::standard().unwrap();
        for i in 0..MAX_RECORDS {
            catalog.register_alias(&format!("local{i}"), "udp").unwrap();
        }
        let mut text = catalog.export_profile().unwrap();
        catalog.register_alias("overflow", "udp").unwrap();
        assert!(catalog.export_profile().is_err());
        text.push_str("alias\toverflow\tudp\n");
        let mut empty = Catalog::standard().unwrap();
        assert!(empty.apply_profile(&text).unwrap_err().contains("record"));
        assert_eq!(empty.aliases().count(), 0);
    }
}
