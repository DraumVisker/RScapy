use std::{io::Read, path::Path};

use rustyline::error::ReadlineError;
use rustyline::history::DefaultHistory;
use rustyline::{Config, Editor};

use rscapy_core::checksum::internet_checksum;
use rscapy_engine::runtime::Engine;
use rscapy_script::evaluator::ScriptEngine;

use crate::completion::ShellHelper;
use crate::glance;
use crate::persistence;
use crate::workspace::Workspace;

type ShellResult<T> = Result<T, Box<dyn std::error::Error>>;

fn hexdump(data: &[u8]) {
    for (index, chunk) in data.chunks(16).enumerate() {
        print!("{:08x}  ", index * 16);

        for byte in chunk {
            print!("{byte:02x} ");
        }

        for _ in chunk.len()..16 {
            print!("   ");
        }

        print!(" |");

        for byte in chunk {
            let character = if byte.is_ascii_graphic() {
                char::from(*byte)
            } else {
                ".".chars().next().unwrap_or_default()
            };

            print!("{character}");
        }

        println!("|");
    }
}

fn parse_hex(input: &str) -> Result<Vec<u8>, String> {
    input
        .split_whitespace()
        .map(|part| u8::from_str_radix(part, 16).map_err(|_| format!("Invalid hex byte: {part}")))
        .collect()
}

fn read_script(reader: impl Read) -> Result<String, String> {
    const LIMIT: usize = 1024 * 1024;
    let mut bytes = Vec::new();
    reader
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > LIMIT {
        return Err("Script too large".into());
    }
    String::from_utf8(bytes).map_err(|error| error.to_string())
}

fn help() {
    println!();
    println!("RScapy Interactive Commands");
    println!("--------------------------------------------");
    println!("help                 Command reference");
    println!("version              Framework version");
    println!("protocols            Registered protocols");
    println!("interfaces           Available interfaces");
    println!("let NAME HEX         Create byte variable");
    println!("hex NAME             Hex and ASCII viewer");
    println!("checksum NAME        Internet checksum");
    println!("glance               Workspace overview");
    println!("vars                 List variables");
    println!("unset NAME           Remove variable");
    println!("save                 Save current session");
    println!("restore              Restore current session");
    println!("session NAME         Switch session");
    println!("autosave on|off      Configure autosave");
    println!("history              Display command history");
    println!("history WORD         Search history");
    println!("pcap PATH            Inspect capture file");
    println!("eval CODE            Evaluate Rhai code");
    println!("run PATH             Execute Rhai script");
    println!("clear                Clear screen");
    println!("exit                 Exit RScapy");
    println!("--------------------------------------------");
    println!("Up/Down: History | Ctrl-R: Search | Tab: Complete");
    println!();
}

pub fn run() -> ShellResult<()> {
    let engine = Engine::new();
    let mut script = ScriptEngine::new();

    let mut session = String::from("default");
    let mut session_file = persistence::session_path(&session)?;

    let mut workspace = if session_file.try_exists()? {
        persistence::load(&session_file)?
    } else {
        Workspace::default()
    };

    let history_path = persistence::state_directory()?.join("history.txt");

    let config = Config::builder().max_history_size(10000)?.build();

    let mut editor = Editor::<ShellHelper, DefaultHistory>::with_config(config)?;

    editor.set_helper(Some(ShellHelper::default()));

    if history_path.try_exists()? {
        editor.load_history(&history_path)?;
    }

    let mut autosave = false;

    println!();
    println!("RScapy {}", env!("CARGO_PKG_VERSION"));
    println!("Native Rust Packet Manipulation Framework");
    println!("Interactive Workspace");
    println!("Session: {session}");
    println!("Restored variables: {}", workspace.variables.len());
    println!("Autosave: disabled until explicitly enabled");
    println!("Type help for command reference");
    println!();

    loop {
        let prompt = format!("rscapy [{session}] > ");

        match editor.readline(&prompt) {
            Ok(line) => {
                let line = line.trim();

                if line.is_empty() {
                    continue;
                }

                editor.add_history_entry(line)?;
                editor.save_history(&history_path)?;

                workspace.commands = workspace.commands.saturating_add(1);

                let (command, argument) =
                    line.split_once(char::is_whitespace).unwrap_or((line, ""));

                let argument = argument.trim();

                let result: Result<(), String> = match command {
                    "exit" | "exit()" | "quit" | "quit()" => break,

                    _ if crate::commands::is_command(line) => {
                        crate::commands::execute(&mut workspace, line).map(|output| {
                            println!("{output}");
                        })
                    }

                    "help" => {
                        help();
                        Ok(())
                    }

                    "version" => {
                        println!("{}", env!("CARGO_PKG_VERSION"));
                        Ok(())
                    }

                    "protocols" => {
                        println!("Registered: {}", engine.registry.len());

                        for protocol in engine.registry.list() {
                            println!("{} - {}", protocol.id, protocol.name);
                        }

                        Ok(())
                    }

                    "interfaces" => rscapy_io::interface::list().map(|interfaces| {
                        for interface in interfaces {
                            println!(
                                "{:<20} {}",
                                interface.name,
                                interface.description.unwrap_or_default(),
                            );
                        }
                    }),

                    "glance" | "vars" => {
                        glance::render(&workspace);
                        Ok(())
                    }

                    "history" => {
                        use rustyline::history::SearchDirection;

                        let history = editor.history();

                        if argument.is_empty() {
                            println!("History file: {}", history_path.display());
                            println!("Use Ctrl-R to search interactively");
                        } else {
                            use rustyline::history::History;

                            if let Some(item) = history
                                .search(
                                    argument,
                                    history.len().saturating_sub(1),
                                    SearchDirection::Reverse,
                                )
                                .map_err(|error| error.to_string())?
                            {
                                println!("{}", item.entry);
                            } else {
                                println!("No matching command");
                            }
                        }

                        Ok(())
                    }

                    "clear" => {
                        editor.clear_screen()?;
                        Ok(())
                    }

                    "save" => persistence::save(&session_file, &workspace)
                        .map_err(|error| error.to_string())
                        .map(|()| println!("Session saved")),

                    "restore" => persistence::load(&session_file)
                        .map_err(|error| error.to_string())
                        .map(|restored| {
                            workspace = restored;
                            script = ScriptEngine::new();
                            println!("Session restored");
                        }),

                    "session" => match persistence::session_path(argument) {
                        Ok(path) => {
                            let loaded = path.try_exists().and_then(|exists| {
                                if exists {
                                    persistence::load(&path)
                                } else {
                                    Ok(Workspace::default())
                                }
                            });

                            match loaded {
                                Ok(value) => {
                                    workspace = value;
                                    session = argument.into();
                                    session_file = path;
                                    script = ScriptEngine::new();
                                    println!("Session: {session}");
                                    Ok(())
                                }

                                Err(error) => Err(error.to_string()),
                            }
                        }

                        Err(error) => Err(error.to_string()),
                    },

                    "autosave" => match argument {
                        "on" => {
                            autosave = true;
                            println!("Autosave enabled");
                            Ok(())
                        }

                        "off" => {
                            autosave = false;
                            println!("Autosave disabled");
                            Ok(())
                        }

                        _ => Err("Usage: autosave on|off".into()),
                    },

                    "let" => {
                        if let Some((name, input)) = argument.split_once(char::is_whitespace) {
                            if input.len() > 16 * 1024 * 1024 {
                                Err("Input too large".into())
                            } else {
                                parse_hex(input).and_then(|data| {
                                    let length = data.len();
                                    workspace.insert(name.into(), data)?;
                                    println!("{name}: {length} bytes");
                                    Ok(())
                                })
                            }
                        } else {
                            Err("Usage: let NAME HEX".into())
                        }
                    }

                    "unset" => {
                        if workspace.variables.remove(argument).is_some() {
                            script.unset(argument);
                            println!("Removed: {argument}");
                            Ok(())
                        } else {
                            Err("Unknown variable".into())
                        }
                    }

                    "hex" | "checksum" => match workspace.variables.get(argument) {
                        Some(data) => {
                            if command == "hex" {
                                hexdump(data);
                            } else {
                                println!("0x{:04x}", internet_checksum(data));
                            }

                            Ok(())
                        }

                        None => Err(format!("Unknown variable: {argument}")),
                    },

                    "pcap" => rscapy_pcap::reader::read_capture(
                        Path::new(argument),
                        10000,
                        32 * 1024 * 1024,
                    )
                    .map(|records| {
                        println!("Packets loaded: {}", records.len());

                        for (index, packet) in records.iter().take(20).enumerate() {
                            println!(
                                "{:>5}  link={}  captured={}  original={}",
                                index + 1,
                                packet.link_type,
                                packet.captured_length,
                                packet.original_length,
                            );
                        }
                    }),

                    "eval" => {
                        for (name, value) in &workspace.variables {
                            script.set_bytes(name, value.clone());
                        }

                        script.eval(argument).map(|value| {
                            println!("{value}");
                        })
                    }

                    "run" => std::fs::File::open(argument)
                        .map_err(|error| error.to_string())
                        .and_then(read_script)
                        .and_then(|code| {
                            for (name, value) in &workspace.variables {
                                script.set_bytes(name, value.clone());
                            }

                            script.eval(&code)
                        })
                        .map(|value| println!("{value}")),

                    _ => Err(format!("Unknown command: {command}")),
                };

                if let Err(error) = result {
                    workspace.errors = workspace.errors.saturating_add(1);

                    eprintln!("Error: {error}");
                }

                if autosave {
                    persistence::save(&session_file, &workspace)?;
                }
            }

            Err(ReadlineError::Interrupted) => {
                println!("Interrupted");
            }

            Err(ReadlineError::Eof) => break,

            Err(error) => return Err(error.into()),
        }
    }

    editor.save_history(&history_path)?;

    if autosave {
        persistence::save(&session_file, &workspace)?;
        println!("Session saved");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_size_is_bounded_during_read() {
        let limit = 1024 * 1024;
        let mut data = vec![b'x'; limit + 2];
        assert_eq!(read_script(&data[..limit]).unwrap().len(), limit);
        let mut input = data.as_slice();
        assert_eq!(read_script(&mut input).unwrap_err(), "Script too large");
        assert_eq!(input.len(), 1);
        data[0] = 0xff;
        assert!(read_script(&data[..1]).is_err());
    }
}
