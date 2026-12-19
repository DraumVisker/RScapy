use std::process::ExitCode;

use rscapy_core::types::DecodeMode;
use rscapy_packet::analysis::display;
use rscapy_packet::standard::analysis::analyze;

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
    let mut args = std::env::args().skip(1);

    let protocol = args.next().ok_or("Usage: decode PROTOCOL HEX")?;

    let hex: String = args
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|character| !character.is_ascii_whitespace() && *character != char::from(58))
        .collect();

    if hex.is_empty()
        || hex.len() > 131072
        || !hex.len().is_multiple_of(2)
        || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("Invalid hexadecimal input".into());
    }

    let mut bytes = Vec::new();

    for offset in (0..hex.len()).step_by(2) {
        bytes.push(
            u8::from_str_radix(&hex[offset..offset + 2], 16).map_err(|error| error.to_string())?,
        );
    }

    let (_, report) =
        analyze(&protocol, &bytes, DecodeMode::Permissive).map_err(|error| error.to_string())?;

    println!("=== SUMMARY ===");
    println!("{}", display::summary(&report));

    println!("\n=== PACKET TREE ===");
    println!("{}", display::tree(&report));

    println!("=== EXPLANATION ===");
    println!("{}", display::explain(&report));

    println!("=== HEX / ASCII ===");
    println!("{}", display::hexdump(&bytes, 4096));

    println!("=== PACKET ADVISOR ===");
    println!("{}", display::diagnose(&report));

    Ok(())
}
