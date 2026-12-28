//! Rhai's `conf` object shares settings, never network or viewer grants.
//! Use `conf.help("iface")`, `conf.switch_profile("lab")`, and
//! `conf.import_toml(text)` / `conf.export_toml()` for profile management.

use crate::config::Config;
use rhai::{Array, Dynamic, Engine, EvalAltResult, INT, Scope};

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

const STRINGS: &[&str] = &["iface", "filter", "theme"];
const INTEGERS: &[&str] = &["snaplen", "timeout_ms", "history_limit", "verbose"];
const FLAGS: &[&str] = &["autosave", "monitor"];
use crate::config_catalog::KEYS as CATALOG;
const METHODS: &[&str] = &[
    "keys",
    "help",
    "describe",
    "search",
    "diff",
    "profile",
    "warning",
    "save",
    "load",
    "reset",
    "profiles",
    "switch_profile",
    "dirty",
    "revision",
    "export_toml",
    "import_toml",
];

pub(crate) fn complete(prefix: &str, names: &mut Vec<String>) {
    if "conf".starts_with(prefix) && !names.iter().any(|name| name == "conf") {
        names.push("conf".into());
    }
    if let Some(member) = prefix.strip_prefix("conf.") {
        names.extend(
            [STRINGS, INTEGERS, FLAGS, CATALOG, METHODS]
                .into_iter()
                .flatten()
                .filter(|key| key.starts_with(member))
                .map(|key| format!("conf.{key}")),
        );
        names.sort_unstable();
        names.dedup();
    }
}

// Rust's Dynamic::to_string does not dispatch to Rhai's registered formatter.
pub(crate) fn display(value: Dynamic) -> Dynamic {
    if value.is::<Config>() {
        value.cast::<Config>().describe().into()
    } else {
        value
    }
}

fn read<T: std::str::FromStr>(config: &Config, key: &str) -> ScriptResult<T> {
    config
        .get(key)?
        .parse()
        .map_err(|_| format!("Invalid value for conf.{key}").into())
}

fn strings(values: Vec<String>) -> Array {
    values.into_iter().map(Dynamic::from).collect()
}

pub(crate) fn register(engine: &mut Engine, config: Config) -> Scope<'static> {
    engine.register_type_with_name::<Config>("Config");
    for &key in STRINGS {
        engine.register_get_set(
            key,
            move |c: &mut Config| -> ScriptResult<String> { Ok(c.get(key)?) },
            move |c: &mut Config, value: String| -> ScriptResult<()> { Ok(c.set(key, &value)?) },
        );
    }
    for &key in INTEGERS {
        engine.register_get_set(
            key,
            move |c: &mut Config| read::<INT>(c, key),
            move |c: &mut Config, value: INT| -> ScriptResult<()> {
                Ok(c.set(key, &value.to_string())?)
            },
        );
    }
    for &key in FLAGS {
        engine.register_get_set(
            key,
            move |c: &mut Config| read::<bool>(c, key),
            move |c: &mut Config, value: bool| -> ScriptResult<()> {
                Ok(c.set(key, &value.to_string())?)
            },
        );
    }
    for &key in CATALOG {
        engine.register_get(key, move |_: &mut Config| -> ScriptResult<String> {
            crate::config_catalog::get(key).ok_or_else(|| format!("Unavailable: conf.{key}").into())
        });
    }
    for name in ["to_string", "to_debug", "describe", "help"] {
        engine.register_fn(name, |c: &mut Config| c.describe());
    }
    engine.register_fn("keys", |c: &mut Config| {
        let mut keys = c.keys();
        keys.extend(CATALOG.iter().map(|&key| key.to_owned()));
        strings(keys)
    });
    engine.register_fn("help", |c: &mut Config, key: &str| c.help(key));
    engine.register_fn("search", |c: &mut Config, term: &str| c.search(term));
    engine.register_fn("diff", |c: &mut Config| c.diff());
    engine.register_fn("profile", |c: &mut Config| c.profile());
    engine.register_fn("warning", |c: &mut Config| c.warning());
    engine.register_fn("dirty", |c: &mut Config| c.dirty());
    engine.register_fn("revision", |c: &mut Config| -> ScriptResult<INT> {
        INT::try_from(c.revision())
            .map_err(|_| "Configuration revision exceeds Rhai integer range".into())
    });
    engine.register_fn("profiles", |c: &mut Config| strings(c.profiles()));
    engine.register_fn(
        "switch_profile",
        |c: &mut Config, name: &str| -> ScriptResult<()> { Ok(c.switch(name)?) },
    );
    engine.register_fn("export_toml", |c: &mut Config| c.export_toml());
    engine.register_fn(
        "import_toml",
        |c: &mut Config, text: &str| -> ScriptResult<()> { Ok(c.import_toml(text)?) },
    );
    engine.register_fn("save", |c: &mut Config| -> ScriptResult<()> {
        Ok(c.save()?)
    });
    engine.register_fn("load", |c: &mut Config| -> ScriptResult<()> {
        Ok(c.load()?)
    });
    engine.register_fn("reset", |c: &mut Config| -> ScriptResult<()> {
        Ok(c.reset()?)
    });

    let mut scope = Scope::new();
    scope.push("conf", config);
    scope
}
