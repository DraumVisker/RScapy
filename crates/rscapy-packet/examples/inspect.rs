use std::process::ExitCode;

use rscapy_core::limits::ResourceLimits;
use rscapy_packet::analysis::{display, inspect};
use rscapy_packet::payload::Packet;
use rscapy_registry::discovery::ProtocolRegistry;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,

        Err(error) => {
            eprintln!("Error: {error}");

            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();

    if arguments.is_empty() {
        println!("Usage: inspect HEX_BYTES");

        println!("Example: inspect 45 00 00 14");

        return Ok(());
    }

    let mut input = String::new();

    for argument in arguments {
        for character in argument.chars() {
            if character.is_ascii_whitespace() || character == char::from(58) {
                continue;
            }

            if !character.is_ascii_hexdigit() {
                return Err("Invalid hexadecimal input".into());
            }

            if input.len() >= 2 * 65536 {
                return Err("Input limit exceeded".into());
            }

            input.push(character);
        }
    }

    if !input.len().is_multiple_of(2) {
        return Err("Hexadecimal input has an odd length".into());
    }

    let mut data = Vec::new();

    for offset in (0..input.len()).step_by(2) {
        let byte = u8::from_str_radix(&input[offset..offset + 2], 16)
            .map_err(|error| error.to_string())?;

        data.push(byte);
    }

    let packet = Packet {
        layers: Vec::new(),
        payload: data.clone(),
    };

    let registry = ProtocolRegistry::new();

    let report = inspect(&packet, data.len(), &registry, &ResourceLimits::default())
        .map_err(|error| error.to_string())?;

    println!("=== PACKET SUMMARY ===");
    println!("{}", display::summary(&report));

    println!("\n=== PACKET TREE ===");
    println!("{}", display::tree(&report));

    println!("=== HEX / ASCII ===");
    println!("{}", display::hexdump(&data, 4096));

    println!("=== BINARY ===");
    println!("{}", display::bindump(&data, 64));

    println!("=== PACKET ADVISOR ===");
    println!("{}", display::diagnose(&report));

    Ok(())
}
