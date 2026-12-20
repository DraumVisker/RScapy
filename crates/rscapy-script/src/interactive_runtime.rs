use std::sync::{Arc, Mutex};

use rhai::{Dynamic, Engine, INT, Scope};

use crate::network_api::{self, LivePermission};
use crate::{api_inventory, native_packet::NativePacket, packet_api};

pub const MAX_OUTPUT: usize = 262_144;
pub const MAX_SOURCE: usize = 65_536;
pub const MAX_HISTORY: usize = 64;

#[derive(Debug, Clone)]
pub struct Submission {
    pub source: String,
    pub output: String,
    pub success: bool,
}

#[derive(Debug, Default)]
struct OutputBuffer {
    text: String,
    truncated: bool,
}

impl OutputBuffer {
    fn append(&mut self, value: &str) {
        if self.truncated {
            return;
        }

        let remaining = MAX_OUTPUT.saturating_sub(self.text.len());

        if value.len().saturating_add(1) > remaining {
            self.truncated = true;
            return;
        }

        self.text.push_str(value);
        self.text.push(char::from(10));
    }

    fn take(&mut self) -> String {
        let mut output = std::mem::take(&mut self.text);

        if self.truncated {
            output.push_str("[Output truncated]");
            output.push(char::from(10));
        }

        self.truncated = false;

        output
    }
}

fn emit(buffer: &Arc<Mutex<OutputBuffer>>, value: &str) {
    if let Ok(mut output) = buffer.lock() {
        output.append(value);
    }
}

pub struct InteractiveRuntime {
    engine: Engine,
    scope: Scope<'static>,
    output: Arc<Mutex<OutputBuffer>>,
    history: Vec<Submission>,
    permission: LivePermission,
}

impl Default for InteractiveRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl InteractiveRuntime {
    pub fn new() -> Self {
        let mut engine = Engine::new();

        engine.set_max_operations(100_000);
        engine.set_max_string_size(MAX_OUTPUT);
        engine.set_max_array_size(4096);
        engine.set_max_map_size(1024);
        engine.set_max_call_levels(32);

        packet_api::register(&mut engine);

        let permission = LivePermission::default();

        network_api::register_live(&mut engine, permission.clone());

        let output = Arc::new(Mutex::new(OutputBuffer::default()));

        let sink = Arc::clone(&output);

        engine.on_print(move |text| {
            emit(&sink, text);
        });

        let sink = Arc::clone(&output);

        engine.on_debug(move |text, _, _| {
            emit(&sink, text);
        });

        let sink = Arc::clone(&output);

        engine.register_fn("println", move |value: &str| {
            emit(&sink, value);
        });

        let sink = Arc::clone(&output);

        engine.register_fn("println", move |value: INT| {
            emit(&sink, &value.to_string());
        });

        let sink = Arc::clone(&output);

        engine.register_fn("println", move |packet: &mut NativePacket| {
            let value = packet.summary().unwrap_or_else(|error| error);

            emit(&sink, &value);
        });

        let sink = Arc::clone(&output);

        engine.register_fn("println", move |value: bool| {
            emit(&sink, &value.to_string());
        });

        Self {
            engine,
            scope: Scope::new(),
            output,
            history: Vec::new(),
            permission,
        }
    }

    pub fn arm_network(&self) {
        self.permission.arm();
    }

    pub fn revoke_network(&self) {
        self.permission.revoke();
    }

    pub fn network_armed(&self) -> bool {
        self.permission.is_armed()
    }

    pub fn submit(&mut self, source: &str) -> Submission {
        if source.len() > MAX_SOURCE {
            self.permission.revoke();
            return Submission {
                source: String::new(),
                output: "Source size limit exceeded".into(),
                success: false,
            };
        }

        let result = self
            .engine
            .eval_with_scope::<Dynamic>(&mut self.scope, source);
        self.permission.revoke();

        let (success, message) = match result {
            Ok(value) => (
                true,
                if value.is_unit() {
                    String::new()
                } else {
                    value.to_string()
                },
            ),

            Err(error) => (false, format!("ERROR: {error}")),
        };

        if !message.is_empty() {
            emit(&self.output, &message);
        }

        let output = self
            .output
            .lock()
            .map(|mut buffer| buffer.take())
            .unwrap_or_else(|_| "Output buffer unavailable".into());

        let submission = Submission {
            source: source.into(),
            output,
            success,
        };

        if self.history.len() >= MAX_HISTORY {
            self.history.remove(0);
        }

        self.history.push(submission.clone());

        submission
    }

    pub fn history(&self) -> &[Submission] {
        &self.history
    }

    pub fn complete(&self, prefix: &str) -> Vec<String> {
        api_inventory::registry()
            .map(|registry| registry.complete(prefix))
            .unwrap_or_default()
    }

    pub fn inspection_target(&self) -> String {
        if let Some(target) = self
            .scope
            .get_value::<rhai::ImmutableString>("inspect_target")
        {
            let name = target.as_str();

            let mut bytes = name.bytes();

            if name.len() <= 64
                && bytes
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == 95)
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == 95)
            {
                return name.to_owned();
            }
        }

        "pkt".into()
    }

    pub fn inspect(&self, variable: &str) -> Result<String, String> {
        let packet = self
            .scope
            .get_value::<NativePacket>(variable)
            .ok_or("Packet variable not found")?;

        packet.show()
    }

    pub fn hex(&self, variable: &str) -> Result<String, String> {
        let packet = self
            .scope
            .get_value::<NativePacket>(variable)
            .ok_or("Packet variable not found")?;

        Ok(packet.hexdump())
    }

    pub fn capture_summary(&self) -> String {
        self.scope
            .get_value::<rscapy_pcap::collection::CaptureCollection>("capture")
            .map_or_else(
                || "No capture loaded. Assign rdpcap or sniff to capture.".into(),
                |capture| capture.summary(),
            )
    }

    pub fn api_help(&self) -> String {
        api_inventory::inventory().unwrap_or_else(|error| error)
    }
}
