use std::collections::VecDeque;

use super::{
    construction, dependency::ResolutionPolicy, dependency_ip::ExplicitIpv4Udp,
    layer_engine::ExtensionType, lifecycle::PacketDocument, unified, workbench,
};

pub const COMMANDS: &[&str] = &[
    "load",
    "show",
    "hex",
    "field",
    "set",
    "edit",
    "insert",
    "remove",
    "normalize",
    "resolve",
    "extension-add",
    "extension-remove",
    "undo",
    "redo",
    "reset",
    "compare",
    "protocols",
    "history",
    "help",
];

const MAX_HISTORY: usize = 128;
const MAX_COMMAND: usize = 140000;
const MAX_PACKET: usize = 65535;
const MAX_OUTPUT: usize = 65536;

#[derive(Debug)]
pub struct Workbench {
    protocol: String,
    packet: Option<PacketDocument>,
    history: VecDeque<String>,
}

impl Default for Workbench {
    fn default() -> Self {
        Self {
            protocol: "ipv4".into(),
            packet: None,
            history: VecDeque::new(),
        }
    }
}

fn index(text: &str) -> Result<usize, String> {
    text.parse::<usize>().map_err(|error| error.to_string())
}

fn number(text: &str) -> Result<u128, String> {
    if let Some(hex) = text.strip_prefix("0x") {
        u128::from_str_radix(hex, 16)
    } else {
        text.parse::<u128>()
    }
    .map_err(|error| error.to_string())
}

fn bounded(mut text: String) -> String {
    if text.len() > MAX_OUTPUT {
        let mut end = MAX_OUTPUT;

        while !text.is_char_boundary(end) {
            end -= 1;
        }

        text.truncate(end);
        text.push_str(" [output truncated]");
    }

    text
}

pub fn complete(prefix: &str) -> Vec<String> {
    COMMANDS
        .iter()
        .filter(|command| command.starts_with(prefix))
        .map(|command| (*command).to_string())
        .collect()
}

impl Workbench {
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        self.packet.as_ref().map(PacketDocument::bytes)
    }

    pub fn history(&self) -> &VecDeque<String> {
        &self.history
    }

    pub fn is_modified(&self) -> bool {
        self.packet
            .as_ref()
            .is_some_and(PacketDocument::is_modified)
    }

    fn document(&self) -> Result<&PacketDocument, String> {
        self.packet
            .as_ref()
            .ok_or_else(|| "No packet loaded".into())
    }

    fn document_mut(&mut self) -> Result<&mut PacketDocument, String> {
        self.packet
            .as_mut()
            .ok_or_else(|| "No packet loaded".into())
    }

    pub fn load(&mut self, protocol: &str, bytes: Vec<u8>) -> Result<(), String> {
        let registry = unified::registry()?;

        if !registry
            .list()
            .iter()
            .any(|metadata| metadata.id.as_str() == protocol)
        {
            return Err("Unknown protocol".into());
        }

        if bytes.is_empty() {
            return Err("Empty packet".into());
        }

        let candidate = PacketDocument::new(bytes, MAX_PACKET)?;

        unified::decode(protocol, candidate.bytes())?;

        self.packet = Some(candidate);
        self.protocol = protocol.to_string();

        Ok(())
    }

    pub fn inspect(&self) -> Result<String, String> {
        let packet = self.document()?;

        let (_, report) = unified::inspect(&self.protocol, packet.bytes())?;

        let mut result = crate::analysis::display::summary(&report);

        result.push(char::from(10));

        result.push_str(&crate::analysis::display::tree(&report));

        result.push(char::from(10));

        result.push_str(&crate::analysis::display::diagnose(&report));

        Ok(bounded(result))
    }

    pub fn hex(&self) -> String {
        match self.bytes() {
            Some(bytes) => {
                let limit = bytes.len().min(4096);

                crate::analysis::display::hexdump(bytes, limit)
            }

            None => "No packet loaded".into(),
        }
    }

    pub fn execute(&mut self, command: &str) -> Result<String, String> {
        if command.len() > MAX_COMMAND {
            return Err("Command limit exceeded".into());
        }

        let command = command.trim();

        if command.is_empty() {
            return Ok(String::new());
        }

        let parts: Vec<&str> = command.split_whitespace().collect();

        if parts.first() != Some(&"history") {
            if self.history.len() >= MAX_HISTORY {
                self.history.pop_front();
            }

            self.history.push_back(command.to_string());
        }

        self.dispatch(&parts).map(bounded)
    }

    fn dispatch(&mut self, parts: &[&str]) -> Result<String, String> {
        match parts {
            ["load", protocol, hex] => {
                self.load(protocol, workbench::parse_hex(hex)?)?;

                Ok("Packet loaded".into())
            }

            ["show"] => self.inspect(),

            ["hex"] => Ok(self.hex()),

            ["field", layer, name] => super::selection::field(
                &self.protocol,
                self.document()?.bytes(),
                index(layer)?,
                name,
            ),

            ["set", layer, name, value] => {
                self.document_mut()?
                    .set_unsigned_ip(index(layer)?, name, number(value)?)?;

                Ok("Field updated".into())
            }

            ["edit", offset, length, hex] => {
                let replacement = if *hex == "-" {
                    Vec::new()
                } else {
                    workbench::parse_hex(hex)?
                };

                self.document_mut()?
                    .replace(index(offset)?, index(length)?, &replacement)?;

                Ok("Raw bytes updated".into())
            }

            ["insert", offset, hex] => {
                let bytes = workbench::parse_hex(hex)?;

                self.document_mut()?.insert(index(offset)?, &bytes)?;

                Ok("Raw bytes inserted".into())
            }

            ["remove", offset, length] => {
                self.document_mut()?
                    .remove(index(offset)?, index(length)?)?;

                Ok("Raw bytes removed".into())
            }

            ["normalize"] => {
                self.document_mut()?.normalize_ip()?;

                Ok("Packet normalized".into())
            }

            ["resolve"] => {
                self.document_mut()?.resolve_ipv4_udp_dependencies(
                    ExplicitIpv4Udp::default(),
                    ResolutionPolicy::Automatic,
                )?;

                Ok("Dependencies resolved".into())
            }

            ["extension-add", name] => {
                let kind = match *name {
                    "hop" => ExtensionType::HopByHop,

                    "destination" => ExtensionType::Destination,

                    _ => return Err("Unknown extension".into()),
                };

                self.document_mut()?.insert_ipv6_extension(kind)?;

                Ok("Extension inserted".into())
            }

            ["extension-remove", position] => {
                self.document_mut()?
                    .remove_ipv6_extension(index(position)?)?;

                Ok("Extension removed".into())
            }

            ["undo"] => {
                if self.document_mut()?.undo() {
                    Ok("Undo complete".into())
                } else {
                    Ok("Nothing to undo".into())
                }
            }

            ["redo"] => {
                if self.document_mut()?.redo() {
                    Ok("Redo complete".into())
                } else {
                    Ok("Nothing to redo".into())
                }
            }

            ["reset"] => {
                self.document_mut()?.reset()?;

                Ok("Original packet restored".into())
            }

            ["compare"] => {
                let difference = self.document()?.differences(256);

                Ok(super::lifecycle::render_difference(&difference))
            }

            ["protocols"] => {
                let registry = unified::registry()?;

                Ok(registry
                    .list()
                    .iter()
                    .map(|metadata| metadata.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "))
            }

            ["history"] => Ok(self
                .history
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(&char::from(10).to_string())),

            ["help"] => Ok([
                "load PROTOCOL HEX",
                "show",
                "hex",
                "field LAYER NAME",
                "set LAYER NAME VALUE",
                "edit OFFSET LENGTH HEX|-",
                "insert OFFSET HEX",
                "remove OFFSET LENGTH",
                "normalize",
                "resolve",
                "extension-add hop|destination",
                "extension-remove INDEX",
                "undo | redo | reset",
                "compare | protocols | history",
            ]
            .join(&char::from(10).to_string())),

            _ => Err("Unknown command or invalid arguments. Use help.".into()),
        }
    }

    pub fn export_hex(&self) -> Result<String, String> {
        Ok(construction::hex(self.document()?.bytes()))
    }
}
