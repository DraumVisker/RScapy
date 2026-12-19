use std::fmt::Write as _;

use rscapy_core::checksum::internet_checksum;
use rscapy_core::limits::ResourceLimits;
use rscapy_packet::raw::RawPacket;

use crate::workspace::Workspace;

pub const MAX_INPUT: usize = 1024 * 1024;

pub const COMMANDS: &[&str] = &[
    "let", "raw", "hex", "checksum", "append", "patch", "insert", "remove", "resize", "xor",
    "copy", "unset", "glance", "vars", "length",
];

pub fn parse_hex(input: &str) -> Result<Vec<u8>, String> {
    if input.len() > MAX_INPUT {
        return Err("Input limit exceeded".into());
    }

    input
        .split_whitespace()
        .map(|part| u8::from_str_radix(part, 16).map_err(|_| format!("Invalid hex byte: {part}")))
        .collect()
}

fn offset(value: &str) -> Result<usize, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        usize::from_str_radix(hex, 16).map_err(|error| error.to_string())
    } else {
        value.parse::<usize>().map_err(|error| error.to_string())
    }
}

pub fn hexdump(data: &[u8]) -> String {
    const DISPLAY_LIMIT: usize = 4096;

    let mut output = String::new();
    let data_view = &data[..data.len().min(DISPLAY_LIMIT)];

    for (index, chunk) in data_view.chunks(16).enumerate() {
        let _ = write!(output, "{:08x}  ", index * 16);

        for byte in chunk {
            let _ = write!(output, "{byte:02x} ");
        }

        for _ in chunk.len()..16 {
            output.push_str("   ");
        }

        output.push_str(" |");

        for byte in chunk {
            output.push(if byte.is_ascii_graphic() {
                char::from(*byte)
            } else {
                char::from(46)
            });
        }

        output.push_str(
            "|
",
        );
    }

    if data.len() > DISPLAY_LIMIT {
        let _ = writeln!(output, "Showing {DISPLAY_LIMIT} of {} bytes", data.len());
    }

    output
}

pub fn is_command(code: &str) -> bool {
    code.split_whitespace().next().is_some_and(|command| {
        COMMANDS.contains(&command) && !(command == "let" && code.contains("="))
    })
}

pub fn execute(workspace: &mut Workspace, code: &str) -> Result<String, String> {
    let code = code.trim();

    if code.len() > MAX_INPUT {
        return Err("Input limit exceeded".into());
    }

    let (command, arguments) = code.split_once(char::is_whitespace).unwrap_or((code, ""));

    let arguments = arguments.trim();

    match command {
        "let" | "raw" => {
            let (name, input) = arguments
                .split_once(char::is_whitespace)
                .ok_or("Usage: raw NAME HEX")?;

            let bytes = parse_hex(input)?;
            let length = bytes.len();

            workspace.insert(name.into(), bytes)?;

            return Ok(format!("{name}: {length} bytes"));
        }

        "unset" => {
            workspace
                .variables
                .remove(arguments)
                .ok_or("Unknown variable")?;

            return Ok(format!("Removed: {arguments}"));
        }

        "copy" => {
            let (source, target) = arguments
                .split_once(char::is_whitespace)
                .ok_or("Usage: copy SOURCE TARGET")?;

            let data = workspace
                .variables
                .get(source)
                .ok_or("Unknown source variable")?
                .clone();

            workspace.insert(target.trim().into(), data)?;

            return Ok(format!("Copied {source} to {target}"));
        }

        "vars" | "glance" => {
            let mut output = format!(
                "Variables: {} | Memory: {} B | Errors: {}
",
                workspace.variables.len(),
                workspace.total_bytes(),
                workspace.errors,
            );

            for (name, data) in &workspace.variables {
                let _ = writeln!(output, "{name}: {} bytes", data.len());
            }

            return Ok(output);
        }

        "hex" | "checksum" | "length" => {
            let data = workspace
                .variables
                .get(arguments)
                .ok_or("Unknown variable")?;

            return Ok(match command {
                "hex" => hexdump(data),

                "checksum" => format!("0x{:04x}", internet_checksum(data)),

                _ => format!("{} bytes", data.len()),
            });
        }

        _ => {}
    }

    let (name, arguments) = arguments
        .split_once(char::is_whitespace)
        .ok_or("Packet name and arguments required")?;

    let arguments = arguments.trim();

    let data = workspace.variables.get(name).ok_or("Unknown variable")?;

    let mut packet = RawPacket::from_slice(data, &ResourceLimits::default())
        .map_err(|error| error.to_string())?;

    match command {
        "append" => {
            let bytes = parse_hex(arguments)?;

            packet.append(&bytes).map_err(|error| error.to_string())?;
        }

        "patch" | "insert" => {
            let (position, input) = arguments
                .split_once(char::is_whitespace)
                .ok_or("Offset and bytes required")?;

            let position = offset(position)?;
            let bytes = parse_hex(input)?;

            if command == "patch" {
                packet.replace(position, &bytes)
            } else {
                packet.insert(position, &bytes)
            }
            .map_err(|error| error.to_string())?;
        }

        "remove" => {
            let (position, count) = arguments
                .split_once(char::is_whitespace)
                .ok_or("Offset and length required")?;

            packet
                .remove(offset(position)?, offset(count.trim())?)
                .map_err(|error| error.to_string())?;
        }

        "resize" => {
            packet
                .resize(offset(arguments)?, 0)
                .map_err(|error| error.to_string())?;
        }

        "xor" => {
            let (position, mask) = arguments
                .split_once(char::is_whitespace)
                .ok_or("Offset and mask required")?;

            let mask = u8::from_str_radix(mask.trim(), 16).map_err(|error| error.to_string())?;

            packet
                .xor_byte(offset(position)?, mask)
                .map_err(|error| error.to_string())?;
        }

        _ => return Err(format!("Unknown command: {command}")),
    }

    let length = packet.len();

    workspace.insert(name.into(), packet.into_bytes())?;

    Ok(format!("{name}: {length} bytes"))
}
