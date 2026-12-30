use rhai::{Blob, Dynamic, Engine, Scope};
use rscapy_core::checksum::internet_checksum;

use rscapy_packet::standard::framework::Framework;

pub struct ScriptEngine {
    config: crate::config::Config,
    framework: Option<Framework>,
    engine: Engine,
    viewer: crate::analyzer::ViewerPermission,
    budget: crate::sandbox::SubmissionBudget,
    scope: Scope<'static>,
}

impl Default for ScriptEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptEngine {
    pub fn new() -> Self {
        Self::with_config(Default::default())
    }

    /// Share settings without sharing the engine's permissions or script scope.
    pub fn config(&self) -> crate::config::Config {
        self.config.clone()
    }

    pub fn with_config(config: crate::config::Config) -> Self {
        let mut engine = Engine::new();

        let budget = crate::sandbox::SubmissionBudget::install(&mut engine);
        engine.set_max_call_levels(32);
        engine.set_max_string_size(1024 * 1024);
        engine.set_max_array_size(1024 * 1024);
        engine.set_max_map_size(1024);

        engine.register_fn(
            "bytes",
            |input: &str| -> Result<Blob, Box<rhai::EvalAltResult>> {
                if input.len() > 1024 * 1024 {
                    return Err("Binary input too large".into());
                }

                input
                    .split_whitespace()
                    .map(|part| {
                        u8::from_str_radix(part, 16).map_err(|_| {
                            Box::<rhai::EvalAltResult>::from(format!("Invalid hex: {part}"))
                        })
                    })
                    .collect()
            },
        );

        engine.register_fn("byte_length", |data: Blob| -> i64 { data.len() as i64 });

        engine.register_fn("checksum", |data: Blob| i64::from(internet_checksum(&data)));

        engine.register_fn("hex", |data: Blob| {
            data.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        });

        crate::packet_api::register(&mut engine);
        let viewer = crate::analyzer::register(&mut engine);
        // Standalone engines own an offline replay slot but cannot arm live capture.
        crate::capture_jobs_api::register(&mut engine, Default::default(), Default::default());

        engine.register_fn(
            "inspect_packet",
            |protocol: &str, data: rhai::Blob| -> String {
                rscapy_packet::standard::workbench::inspect(protocol, &data)
                    .unwrap_or_else(|error| format!("Analysis failed: {error}"))
            },
        );

        engine.register_fn("inspect_hex", |protocol: &str, hex: &str| -> String {
            use rscapy_packet::standard::workbench;

            workbench::parse_hex(hex)
                .and_then(|bytes| workbench::inspect(protocol, &bytes))
                .unwrap_or_else(|error| format!("Analysis failed: {error}"))
        });

        let scope = crate::config_api::register(&mut engine, config.clone());
        Self {
            config,
            framework: None,
            viewer,
            engine,
            budget,
            scope,
        }
    }

    /// Opt in to Scapy 2.8 plain-text views and byte helper defaults. This does
    /// not enable live operations or change packet provenance or resource limits.
    pub fn with_scapy_views() -> Self {
        Self::with_scapy_config(Default::default())
    }

    pub fn with_scapy_config(config: crate::config::Config) -> Self {
        let mut runtime = Self::with_config(config);
        crate::common_api::register_scapy_views(&mut runtime.engine);
        runtime
    }

    pub fn with_framework(framework: Framework) -> Self {
        Self {
            framework: Some(framework),
            ..Self::new()
        }
    }

    /// Redirect Rhai `print` and `debug` messages for this engine. Each callback
    /// receives one message without a trailing newline added by the engine.
    /// Debug messages retain Rhai's source and position when available.
    /// The final expression value is still returned separately by `eval`.
    pub fn on_output(&mut self, handler: impl Fn(std::fmt::Arguments<'_>) + Clone + 'static) {
        let print = handler.clone();
        self.engine
            .on_print(move |text| print(format_args!("{text}")));
        self.engine
            .on_debug(move |text, source, pos| match (source, pos) {
                (Some(source), rhai::Position::NONE) => handler(format_args!("{source} | {text}")),
                (Some(source), pos) => handler(format_args!("{source} @ {pos:?} | {text}")),
                (None, rhai::Position::NONE) => handler(format_args!("{text}")),
                (None, pos) => handler(format_args!("{pos:?} | {text}")),
            });
    }

    pub fn set_bytes(&mut self, name: &str, data: Vec<u8>) {
        self.scope.set_or_push(name, data);
    }

    pub fn unset(&mut self, name: &str) {
        // Remove shadowed bindings too, or an earlier packet can resurface.
        while self.scope.remove::<Dynamic>(name).is_some() {}
    }

    pub fn authorize_wireshark_once(&self, path: &str) {
        self.viewer.authorize_once(path);
    }

    /// Allow one Wireshark view of in-memory packets during the next trusted evaluation.
    pub fn authorize_wireshark_packets_once(&self) {
        self.viewer.authorize_packets_once();
    }

    pub fn eval(&mut self, code: &str) -> Result<Dynamic, String> {
        let _viewer = self.viewer.revoke_on_exit();
        if code.len() > 1024 * 1024 {
            return Err("Script too large".into());
        }

        self.budget.reset();
        let mut evaluate = || {
            self.engine
                .eval_with_scope::<Dynamic>(&mut self.scope, code)
                .map(crate::config_api::display)
                .map_err(|error| error.to_string())
        };
        match &self.framework {
            Some(framework) => framework.run(evaluate),
            None => evaluate(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_preserves_unrelated_bindings() {
        let mut engine = ScriptEngine::new();
        engine.set_bytes("packet", vec![1]);
        let _ = engine.eval("let keep = 42; let packet = 2;").unwrap();
        engine.unset("packet");
        assert!(engine.eval("packet").is_err());
        assert_eq!(engine.eval("keep").unwrap().as_int().unwrap(), 42);
    }
}
