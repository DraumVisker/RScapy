use rhai::{Blob, Dynamic, Engine, Scope};
use rscapy_core::checksum::internet_checksum;

pub struct ScriptEngine {
    engine: Engine,
    scope: Scope<'static>,
}

impl Default for ScriptEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptEngine {
    pub fn new() -> Self {
        let mut engine = Engine::new();

        engine.set_max_operations(100_000);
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

        Self {
            engine,
            scope: Scope::new(),
        }
    }

    pub fn set_bytes(&mut self, name: &str, data: Vec<u8>) {
        self.scope.set_or_push(name, data);
    }

    pub fn eval(&mut self, code: &str) -> Result<Dynamic, String> {
        crate::packet_api::register(&mut self.engine);

        self.engine.register_fn(
            "inspect_packet",
            |protocol: &str, data: rhai::Blob| -> String {
                rscapy_packet::standard::workbench::inspect(protocol, &data)
                    .unwrap_or_else(|error| format!("Analysis failed: {error}"))
            },
        );

        self.engine
            .register_fn("inspect_hex", |protocol: &str, hex: &str| -> String {
                use rscapy_packet::standard::workbench;

                workbench::parse_hex(hex)
                    .and_then(|bytes| workbench::inspect(protocol, &bytes))
                    .unwrap_or_else(|error| format!("Analysis failed: {error}"))
            });

        if code.len() > 1024 * 1024 {
            return Err("Script too large".into());
        }

        self.engine
            .eval_with_scope::<Dynamic>(&mut self.scope, code)
            .map_err(|error| error.to_string())
    }
}
