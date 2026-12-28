mod format;
mod store;

use std::{
    collections::BTreeMap,
    env,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub iface: String,
    pub snaplen: i32,
    pub timeout_ms: u64,
    pub filter: String,
    pub autosave: bool,
    pub history_limit: usize,
    pub monitor: bool,
    pub verbose: u8,
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            iface: String::new(),
            snaplen: 65535,
            timeout_ms: 1000,
            filter: String::new(),
            autosave: false,
            history_limit: 100,
            monitor: false,
            verbose: 1,
            theme: "dracula".into(),
        }
    }
}

const FIELDS: &[(&str, &str, &str)] = &[
    (
        "iface",
        "capture",
        "Interface (up to 15 ASCII letters, digits, dot, underscore or hyphen; not any); empty requires explicit selection",
    ),
    ("snaplen", "capture", "Captured bytes per packet (1..65535)"),
    (
        "timeout_ms",
        "capture",
        "Read timeout in milliseconds (1..2000)",
    ),
    (
        "filter",
        "capture",
        "Capture filter expression (up to 1024 bytes)",
    ),
    ("autosave", "storage", "Automatic saving (true or false)"),
    ("history_limit", "history", "History entries (1..256)"),
    (
        "verbose",
        "display",
        "Submission status: 0 errors only, 1 normal, 2 byte counts, 3 also history usage",
    ),
    ("theme", "display", "Terminal colors: dracula or monochrome"),
    (
        "monitor",
        "capture",
        "Monitor mode (true or false; session only)",
    ),
];

impl Settings {
    fn get(&self, key: &str) -> Result<String, String> {
        Ok(match key {
            "iface" => self.iface.clone(),
            "filter" => self.filter.clone(),
            "snaplen" => self.snaplen.to_string(),
            "timeout_ms" => self.timeout_ms.to_string(),
            "autosave" => self.autosave.to_string(),
            "history_limit" => self.history_limit.to_string(),
            "monitor" => self.monitor.to_string(),
            "verbose" => self.verbose.to_string(),
            "theme" => self.theme.clone(),
            _ => return Err(format!("Unknown setting: {key}")),
        })
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let invalid = || format!("Invalid value for {key}");
        if value.chars().any(char::is_control) {
            return Err(invalid());
        }
        let number = |max| {
            value
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=max).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(invalid)
        };
        match key {
            "iface"
                if value.len() <= 15
                    && !value.eq_ignore_ascii_case("any")
                    && !matches!(value, "." | "..")
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) =>
            {
                self.iface = value.into()
            }
            "filter" if value.len() <= 1024 => self.filter = value.into(),
            "snaplen" => self.snaplen = number(65535)? as i32,
            "timeout_ms" => self.timeout_ms = number(2000)?.into(),
            "history_limit" => self.history_limit = number(256)? as usize,
            "autosave" => self.autosave = value.parse().map_err(|_| invalid())?,
            "monitor" => self.monitor = value.parse().map_err(|_| invalid())?,
            "verbose" if matches!(value, "0" | "1" | "2" | "3") => {
                self.verbose = value.parse().map_err(|_| invalid())?;
            }
            "theme" if matches!(value, "dracula" | "monochrome") => self.theme = value.into(),
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Document {
    active: String,
    profiles: BTreeMap<String, Settings>,
}
impl Document {
    fn persistent(&self) -> Self {
        let mut doc = self.clone();
        doc.profiles
            .get_mut(&self.active)
            .expect("active profile")
            .monitor = false;
        doc
    }
}
impl Default for Document {
    fn default() -> Self {
        Self {
            active: "default".into(),
            profiles: BTreeMap::from([("default".into(), Settings::default())]),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    doc: Document,
    saved: Document,
    disk: store::Version,
    sources: BTreeMap<(String, String), &'static str>,
    revision: u64,
    warning: String,
    listeners: Vec<SyncSender<u64>>,
}
impl State {
    fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.listeners.retain(|tx| {
            !matches!(
                tx.try_send(self.revision),
                Err(TrySendError::Disconnected(_))
            )
        });
    }
    fn current(&self) -> &Settings {
        &self.doc.profiles[&self.doc.active]
    }
    fn dirty(&self) -> bool {
        self.disk.repair || self.doc.persistent() != self.saved
    }
    fn line(&self, key: &str) -> String {
        let Some((_, category, description)) = FIELDS.iter().find(|f| f.0 == key) else {
            return format!("Unknown setting: {key}");
        };
        let source = self
            .sources
            .get(&(self.doc.active.clone(), key.into()))
            .copied()
            .unwrap_or("default");
        let value = self.current().get(key).expect("registered setting");
        let default = Settings::default().get(key).expect("registered setting");
        let kind = match key {
            "iface" | "filter" | "theme" => "String",
            "verbose" => "u8",
            "snaplen" => "i32",
            "timeout_ms" => "u64",
            "history_limit" => "usize",
            _ => "bool",
        };
        let apply = match key {
            "autosave" => "immediate, including disabling",
            "history_limit" => "next history update",
            "verbose" => "submission status",
            "theme" => "next frame",
            _ => "next capture",
        };
        format!(
            "{key} = {value:?} (type: {kind}, apply: {apply}, category: {category}, default: {default:?}, source: {source}) — {description}"
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    startup_without_home: bool,
    dir: Option<PathBuf>,
    state: Arc<Mutex<State>>,
}
impl Config {
    pub fn at(dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            ..Self::default()
        }
    }
    pub fn startup() -> Self {
        let absolute = |key| {
            env::var_os(key)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let Some(base) =
            absolute("XDG_CONFIG_HOME").or_else(|| absolute("HOME").map(|p| p.join(".config")))
        else {
            let config = Self {
                startup_without_home: true,
                ..Self::default()
            };
            config.lock().warning = "No absolute configuration home; using memory only".into();
            return config;
        };
        let config = Self::at(base.join("rscapy"));
        if let Err(error) = config.load() {
            config.lock().warning = error;
        }
        config
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn snapshot(&self) -> Settings {
        self.lock().current().clone()
    }
    pub fn profile(&self) -> String {
        self.lock().doc.active.clone()
    }
    pub fn profiles(&self) -> Vec<String> {
        self.lock().doc.profiles.keys().cloned().collect()
    }
    pub fn revision(&self) -> u64 {
        self.lock().revision
    }
    pub fn dirty(&self) -> bool {
        self.lock().dirty()
    }
    pub fn warning(&self) -> String {
        self.lock().warning.clone()
    }
    /// Wakeups coalesce; read revision and snapshot again after receiving one.
    pub fn subscribe(&self) -> Receiver<u64> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.lock().listeners.push(tx);
        rx
    }
    pub fn keys(&self) -> Vec<String> {
        FIELDS.iter().map(|f| f.0.into()).collect()
    }
    pub fn get(&self, key: &str) -> Result<String, String> {
        self.lock().current().get(key)
    }
    pub fn help(&self, key: &str) -> String {
        crate::config_catalog::help(key).unwrap_or_else(|| self.lock().line(key))
    }
    pub fn describe(&self) -> String {
        self.search("")
    }
    pub fn search(&self, term: &str) -> String {
        let state = self.lock();
        let term = term.to_lowercase();
        FIELDS
            .iter()
            .map(|f| state.line(f.0))
            .chain(
                crate::config_catalog::KEYS
                    .iter()
                    .filter_map(|k| crate::config_catalog::help(k)),
            )
            .filter(|line| line.to_lowercase().contains(&term))
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn diff(&self) -> String {
        let state = self.lock();
        let defaults = Settings::default();
        FIELDS
            .iter()
            .filter(|f| state.current().get(f.0) != defaults.get(f.0))
            .map(|f| state.line(f.0))
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn set(&self, key: &str, value: &str) -> Result<(), String> {
        let mut state = self.lock();
        let mut next = state.current().clone();
        next.set(key, value)?;
        if &next != state.current() {
            let name = state.doc.active.clone();
            let mut doc = state.doc.clone();
            doc.profiles.insert(name.clone(), next);
            self.apply(&mut state, doc)?;
            state.sources.insert((name, key.into()), "session");
            state.changed();
        }
        Ok(())
    }
    pub fn reset(&self) -> Result<(), String> {
        let mut state = self.lock();
        let name = state.doc.active.clone();
        let mut doc = state.doc.clone();
        doc.profiles.insert(name.clone(), Settings::default());
        self.apply(&mut state, doc)?;
        state.sources.retain(|(n, _), _| n != &name);
        state.changed();
        Ok(())
    }
    pub fn switch(&self, name: &str) -> Result<(), String> {
        format::validate_name(name)?;
        let mut state = self.lock();
        if state.doc.active == name {
            return Ok(());
        }
        let mut doc = state.doc.clone();
        let previous = doc.active.clone();
        doc.profiles.entry(previous.clone()).or_default().monitor = false;
        doc.profiles.entry(name.into()).or_default();
        doc.active = name.into();
        self.apply(&mut state, doc)?;
        state.sources.remove(&(previous, "monitor".into()));
        state.changed();
        Ok(())
    }
    pub fn export_toml(&self) -> String {
        format::encode(&self.lock().doc)
    }
    pub fn import_toml(&self, text: &str) -> Result<(), String> {
        let parsed = format::parse(text, "import")?;
        let mut state = self.lock();
        self.apply(&mut state, parsed.doc)?;
        state.sources = parsed.sources;
        state.changed();
        Ok(())
    }
    fn apply(&self, state: &mut State, doc: Document) -> Result<(), String> {
        format::check_size(&doc)?;
        if state.current().autosave || doc.profiles[&doc.active].autosave {
            let saved = doc.persistent();
            if saved != state.doc.persistent() {
                self.persist(state, saved)?;
            }
        }
        state.doc = doc;
        Ok(())
    }
    fn persist(&self, state: &mut State, saved: Document) -> Result<(), String> {
        if self.startup_without_home {
            return Err("Cannot save: no absolute configuration home".into());
        }
        if let Some(dir) = &self.dir {
            state.disk = store::save(dir, &state.disk, &format::encode(&saved))?;
        }
        state.saved = saved;
        state.warning.clear();
        Ok(())
    }
    pub fn save(&self) -> Result<(), String> {
        let mut state = self.lock();
        let saved = state.doc.persistent();
        self.persist(&mut state, saved)?;
        state.changed();
        Ok(())
    }
    pub fn load(&self) -> Result<(), String> {
        if self.startup_without_home {
            return Err("Cannot reload: no absolute configuration home".into());
        }
        let mut state = self.lock();
        let (parsed, disk, warning) = if let Some(dir) = &self.dir {
            store::load(dir)?
        } else {
            (
                format::parse(&format::encode(&state.saved), "memory")?,
                store::Version::default(),
                String::new(),
            )
        };
        if state.doc.persistent() != state.saved && disk != state.disk {
            return Err("Reload conflict: unsaved edits and configuration changed on disk".into());
        }
        state.disk = disk;
        state.warning = warning;
        state.sources = parsed.sources;
        state.saved = parsed.doc.clone();
        state.doc = parsed.doc;
        state.changed();
        Ok(())
    }
}
