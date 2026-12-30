use std::sync::{Arc, Mutex};

use rhai::{Dynamic, Engine, Scope};

use crate::network_api::{self, LivePermission};
use crate::{api_inventory, native_packet::NativePacket, packet_api};

pub use crate::analyzer;

pub const MAX_OUTPUT: usize = 262_144;
pub const MAX_SOURCE: usize = 65_536;
/// Default history size; the active limit comes from `conf.history_limit`.
pub const MAX_HISTORY: usize = 100;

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
            let mut end = output.len().min(MAX_OUTPUT - "[Output truncated]\n".len());
            while !output.is_char_boundary(end) {
                end -= 1;
            }
            output.truncate(end);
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
    config: crate::config::Config,
    engine: Engine,
    budget: crate::sandbox::SubmissionBudget,
    scope: Scope<'static>,
    output: Arc<Mutex<OutputBuffer>>,
    history: Vec<Submission>,
    permission: LivePermission,
    viewer: analyzer::ViewerPermission,
    capture_jobs: crate::capture_jobs_api::CaptureController,
}

impl Default for InteractiveRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl InteractiveRuntime {
    /// Load the user's startup configuration. For isolation, inject `Config::default()`.
    pub fn new() -> Self {
        Self::with_config(crate::config::Config::startup())
    }

    pub fn config(&self) -> crate::config::Config {
        self.config.clone()
    }

    /// Settings may be shared, but every runtime starts with fresh permissions.
    pub fn with_config(config: crate::config::Config) -> Self {
        let mut engine = Engine::new();

        let budget = crate::sandbox::SubmissionBudget::install(&mut engine);
        engine.set_max_string_size(MAX_OUTPUT);
        engine.set_max_array_size(4096);
        engine.set_max_map_size(1024);
        engine.set_max_call_levels(32);

        packet_api::register(&mut engine);

        let viewer = analyzer::register(&mut engine);
        let permission = LivePermission::default();

        network_api::register_live(&mut engine, permission.clone());

        let capture_jobs = crate::capture_jobs_api::CaptureController::with_config(config.clone());

        crate::capture_jobs_api::register(&mut engine, permission.clone(), capture_jobs.clone());

        let scope = crate::config_api::register(&mut engine, config.clone());
        crate::capture_api::register_configured(&mut engine, permission.clone(), config.clone());

        let output = Arc::new(Mutex::new(OutputBuffer::default()));

        let sink = Arc::clone(&output);

        engine.on_print(move |text| {
            emit(&sink, text);
        });

        let sink = Arc::clone(&output);

        engine.on_debug(move |text, _, _| {
            emit(&sink, text);
        });

        Self {
            engine,
            budget,
            scope,
            config,
            output,
            history: Vec::new(),
            permission,
            viewer,
            capture_jobs,
        }
    }

    /// Use the same opt-in offline display defaults as `ScriptEngine::with_scapy_views`.
    pub fn with_scapy_views() -> Self {
        let mut runtime = Self::new();
        crate::common_api::register_scapy_views(&mut runtime.engine);
        runtime
    }

    pub fn capture_job_status(&self) -> String {
        self.capture_jobs.status()
    }

    pub fn cancel_capture_job(&self) -> bool {
        self.capture_jobs.cancel()
    }

    pub fn authorize_wireshark_once(&self, path: &str) {
        self.viewer.authorize_once(path);
    }

    /// Allow one Wireshark view of in-memory packets during the next trusted submission.
    pub fn authorize_wireshark_packets_once(&self) {
        self.viewer.authorize_packets_once();
    }

    pub fn arm_network(&self) {
        self.permission.arm();
    }

    /// Narrow an existing one-shot grant without arming an offline runtime.
    pub fn restrict_to_background_send(&self) {
        self.permission.restrict_to_background();
    }

    /// Consume a general one-shot grant, never a background-only grant.
    pub fn consume_capture_permission(&self) -> bool {
        self.permission.consume()
    }

    pub fn revoke_network(&self) {
        self.permission.revoke();
    }

    pub fn network_armed(&self) -> bool {
        self.permission.is_armed()
    }

    pub fn submit(&mut self, source: &str) -> Submission {
        let _viewer = self.viewer.revoke_on_exit();
        if source.len() > MAX_SOURCE {
            self.permission.revoke();
            return Submission {
                source: String::new(),
                output: "Source size limit exceeded".into(),
                success: false,
            };
        }

        self.budget.reset();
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
                    crate::config_api::display(value).to_string()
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

        let limit = self.config.snapshot().history_limit;
        if limit != 0 {
            self.history.push(submission.clone());
        }
        self.history
            .drain(..self.history.len().saturating_sub(limit));

        submission
    }

    pub fn history(&self) -> &[Submission] {
        &self.history
    }

    pub fn complete(&self, prefix: &str) -> Vec<String> {
        let mut names = api_inventory::registry()
            .map(|registry| registry.complete(prefix))
            .unwrap_or_default();
        crate::config_api::complete(prefix, &mut names);
        names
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

    /// Return a working copy, including the packet's existing edit history.
    pub fn inspection_copy(&self) -> Result<NativePacket, String> {
        self.scope
            .get_value::<NativePacket>(&self.inspection_target())
            .ok_or_else(|| "No selected packet. Assign a packet to pkt.".into())
    }

    /// Publish an explicit panel edit without evaluating script source or changing the archive.
    pub fn apply_inspection_copy(
        &mut self,
        packet: NativePacket,
        from_capture: bool,
    ) -> Result<(), String> {
        let target = if from_capture {
            "selected_packet".to_owned()
        } else {
            self.inspection_target()
        };
        if self.scope.is_constant(&target) == Some(true)
            || (from_capture && self.scope.is_constant("inspect_target") == Some(true))
        {
            return Err("The inspection target is read-only".into());
        }
        if self.scope.contains(&target) && self.scope.get_value::<NativePacket>(&target).is_none() {
            return Err("The inspection target is not a packet".into());
        }
        self.scope.set_value(target.clone(), packet);
        if from_capture {
            self.scope
                .set_value("inspect_target", rhai::ImmutableString::from(target));
        }
        Ok(())
    }

    /// Render a snapshot without evaluating source or changing the selected packet.
    pub fn dissection_snapshot(
        &self,
    ) -> Result<rscapy_packet::analysis::dissection::Dissection, String> {
        Ok(self.inspection_copy()?.dissection())
    }

    pub fn graph_preview(&self, mode: &str) -> Result<String, String> {
        self.graph_export(mode, "text")
    }

    /// Render the same inspection target and collection as the graph panel, without running a script.
    pub fn graph_export(&self, mode: &str, format: &str) -> Result<String, String> {
        use crate::packet_list::NativePacketList;
        use rscapy_pcap::collection::CaptureCollection;
        let selected = self
            .scope
            .get_value::<NativePacket>(&self.inspection_target());
        if mode == "layers"
            && let Some(packet) = &selected
        {
            return packet.graph(format);
        }
        let list = if let Some(list) = self.scope.get_value::<NativePacketList>("packets") {
            list
        } else if let Some(capture) = self.scope.get_value::<CaptureCollection>("capture") {
            NativePacketList::from_capture(&capture)?
        } else if let Some(packet) = selected {
            let mut list = NativePacketList::default();
            list.push(packet)?;
            list
        } else {
            return Err("Assign a PacketList to packets, a capture to capture, or a packet to pkt, then press F5.".into());
        };
        if mode == "layers" {
            return list.get(0)?.graph(format);
        }
        list.chart(mode, "", format)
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

    pub fn inspect_live_record(
        &mut self,
        record: &rscapy_pcap::reader::CaptureRecord,
    ) -> Result<(), String> {
        self.apply_inspection_copy(NativePacket::from_capture(record)?, true)
    }

    pub fn capture_count(&self) -> usize {
        self.scope
            .get_value::<rscapy_pcap::collection::CaptureCollection>("capture")
            .map_or(0, |capture| capture.len())
    }

    pub fn select_capture_packet(&mut self, index: usize) -> Result<(), String> {
        let capture = self
            .scope
            .get_value::<rscapy_pcap::collection::CaptureCollection>("capture")
            .ok_or("No capture collection loaded")?;

        let packet = crate::capture_api::get_packet(&capture, index)?;

        self.scope.set_value("selected_packet", packet);

        self.scope.set_value(
            "inspect_target",
            rhai::ImmutableString::from("selected_packet"),
        );

        Ok(())
    }

    pub fn inspected_layer_count(&self) -> usize {
        let Some(packet) = self
            .scope
            .get_value::<NativePacket>(&self.inspection_target())
        else {
            return 0;
        };

        rscapy_packet::standard::unified::decode(packet.protocol(), packet.bytes())
            .map_or(0, |decoded| decoded.layers.len())
    }

    pub fn inspected_layer(&self, index: usize) -> Result<String, String> {
        let packet = self
            .scope
            .get_value::<NativePacket>(&self.inspection_target())
            .ok_or("Packet variable not found")?;

        let layer =
            rscapy_packet::field_engine::inspect_layer(packet.protocol(), packet.bytes(), index)?;

        Ok(format!(
            "Layer {} | {} | offset={} | length={}",
            layer.index, layer.protocol, layer.offset, layer.length,
        ))
    }

    pub fn inspected_layer_hex(&self, index: usize) -> Result<String, String> {
        let packet = self
            .scope
            .get_value::<NativePacket>(&self.inspection_target())
            .ok_or("Packet variable not found")?;

        let layer =
            rscapy_packet::field_engine::inspect_layer(packet.protocol(), packet.bytes(), index)?;

        let bytes =
            rscapy_packet::field_engine::layer_bytes(packet.protocol(), packet.bytes(), index)?;

        let mut lines = vec![format!(
            "{} | offset={} | {} bytes",
            layer.protocol, layer.offset, layer.length,
        )];

        for (row, chunk) in bytes.chunks(16).enumerate() {
            let hex = chunk
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");

            lines.push(format!("{:08x}  {}", layer.offset + row * 16, hex,));
        }

        Ok(lines.join(&char::from(10).to_string()))
    }

    pub fn inspected_snapshot(
        &self,
    ) -> Result<(Vec<u8>, Vec<rscapy_packet::field_engine::LayerSnapshot>), String> {
        let packet = self
            .scope
            .get_value::<NativePacket>(&self.inspection_target())
            .ok_or("Packet variable not found")?;

        let decoded = rscapy_packet::standard::unified::decode(packet.protocol(), packet.bytes())?;

        let layers = (0..decoded.layers.len())
            .filter_map(|index| decoded.layer_at(index))
            .collect();

        Ok((packet.bytes().to_vec(), layers))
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
        api_inventory::user_help().unwrap_or_else(|error| error)
    }
}
