use super::{BTreeMap, Document, Settings};
use toml::{Table, Value};

pub(super) const LIMIT: usize = 65536;
pub(super) const UNSUPPORTED: &str = "Unsupported configuration schema version";
const MAX_PROFILES: usize = 32;

#[derive(Default)]
pub(super) struct Parsed {
    pub doc: Document,
    pub sources: BTreeMap<(String, String), &'static str>,
    pub migrated: bool,
}

pub(super) fn validate_name(name: &str) -> Result<(), String> {
    if !(1..=48).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(
            "Invalid profile name (use 1..48 ASCII letters, digits, underscores or hyphens)".into(),
        );
    }
    Ok(())
}

pub(super) fn encode(doc: &Document) -> String {
    let mut profiles = Table::new();
    for (name, s) in &doc.profiles {
        let mut fields = Table::new();
        fields.insert("iface".into(), Value::String(s.iface.clone()));
        fields.insert("snaplen".into(), Value::Integer(s.snaplen.into()));
        fields.insert("timeout_ms".into(), Value::Integer(s.timeout_ms as i64));
        fields.insert("filter".into(), Value::String(s.filter.clone()));
        fields.insert(
            "history_limit".into(),
            Value::Integer(s.history_limit as i64),
        );
        fields.insert("autosave".into(), Value::Boolean(s.autosave));
        fields.insert("verbose".into(), Value::Integer(s.verbose.into()));
        fields.insert("theme".into(), Value::String(s.theme.clone()));
        profiles.insert(name.clone(), Value::Table(fields));
    }
    let mut root = Table::new();
    root.insert("active".into(), Value::String(doc.active.clone()));
    root.insert("schema_version".into(), Value::Integer(2));
    // Emit scalars before tables regardless of TOML map ordering.
    let mut text = toml::to_string(&root).expect("scalar metadata");
    let mut tables = Table::new();
    tables.insert("profiles".into(), Value::Table(profiles));
    text.push_str(&toml::to_string(&tables).expect("scalar profiles"));
    text
}

pub(super) fn check_size(doc: &Document) -> Result<(), String> {
    if doc.profiles.len() > MAX_PROFILES || encode(doc).len() > LIMIT {
        return Err("Configuration exceeds 32 profiles or 64 KiB".into());
    }
    Ok(())
}

pub(super) fn parse(text: &str, source: &'static str) -> Result<Parsed, String> {
    if text.len() > LIMIT || text.contains('\0') {
        return Err("Configuration exceeds 64 KiB or contains NUL".into());
    }
    // Reject nested containers and dotted assignments before entering the recursive parser.
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if line.starts_with('[') {
            let header = line.split('#').next().unwrap_or_default().trim();
            if header.len() > 64
                || header.matches('.').count() > 1
                || header.matches('[').count() != 1
            {
                return Err("Invalid profile header".into());
            }
        } else {
            let (key, value) = line.split_once('=').ok_or("Expected a scalar assignment")?;
            if !key
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || value.trim_start().starts_with(['[', '{'])
            {
                return Err("Only single-line scalar assignments are supported".into());
            }
        }
    }
    let mut root = text
        .parse::<Table>()
        .map_err(|_| "Invalid configuration TOML")?;
    if matches!(root.get("schema_version"), Some(Value::Integer(v)) if *v > 2) {
        return Err(UNSUPPORTED.into());
    }
    let mut parsed = Parsed::default();
    match root.remove("schema_version") {
        Some(Value::Integer(2)) => {
            let Some(Value::String(active)) = root.remove("active") else {
                return Err("Missing active profile".into());
            };
            let Some(Value::Table(profiles)) = root.remove("profiles") else {
                return Err("Missing profiles".into());
            };
            if !root.is_empty() || profiles.len() > MAX_PROFILES || !profiles.contains_key(&active)
            {
                return Err("Invalid configuration metadata".into());
            }
            parsed.doc.active = active;
            parsed.doc.profiles.clear();
            for (name, fields) in profiles {
                let Value::Table(fields) = fields else {
                    return Err("Expected profile table".into());
                };
                parsed.add(name, fields, source)?;
            }
        }
        None | Some(Value::Integer(1)) if !root.is_empty() => {
            parsed.migrated = true;
            parsed.add("default".into(), root, source)?;
        }
        _ => return Err("Unsupported or empty configuration schema".into()),
    }
    check_size(&parsed.doc)?;
    Ok(parsed)
}
impl Parsed {
    fn add(&mut self, name: String, fields: Table, source: &'static str) -> Result<(), String> {
        validate_name(&name)?;
        let mut settings = Settings::default();
        for (key, value) in fields {
            let raw = match (key.as_str(), value) {
                ("iface" | "filter" | "theme", Value::String(v)) => v,
                ("snaplen" | "timeout_ms" | "history_limit" | "verbose", Value::Integer(v)) => {
                    v.to_string()
                }
                ("autosave", Value::Boolean(v)) => v.to_string(),
                _ => {
                    return Err(
                        "Unknown, session-only or incorrectly typed configuration field".into(),
                    );
                }
            };
            settings.set(&key, &raw)?;
            self.sources.insert((name.clone(), key), source);
        }
        self.doc.profiles.insert(name, settings);
        Ok(())
    }
}
