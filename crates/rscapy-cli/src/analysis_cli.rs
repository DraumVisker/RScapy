use rscapy_packet::standard::workbench;

pub fn execute(arguments: &[String]) -> Result<(), String> {
    match arguments.first().map(String::as_str) {
        Some("inspect") => {
            let protocol = arguments.get(1).ok_or("Usage: inspect PROTOCOL HEX")?;

            let hex = arguments[2..].join(" ");
            let bytes = workbench::parse_hex(&hex)?;

            println!("{}", workbench::inspect(protocol, &bytes)?);

            Ok(())
        }

        Some("inspect-pcap") => {
            let path = arguments.get(1).ok_or("Usage: inspect-pcap PATH")?;

            inspect_capture(path)
        }

        Some("analysis-help") => {
            println!("inspect PROTOCOL HEX");
            println!("inspect-pcap PATH");
            println!("Protocols: ethernet, arp, vlan, ipv4, ipv6, tcp, udp, icmp, icmpv6, dns");

            Ok(())
        }

        _ => Err("Unknown analysis command".into()),
    }
}

fn inspect_capture(path: &str) -> Result<(), String> {
    let records =
        rscapy_pcap::reader::read_capture(std::path::Path::new(path), 20, 16 * 1024 * 1024)
            .map_err(|error| error.to_string())?;

    println!("Capture analysis: up to 20 records");

    for (index, record) in records.iter().enumerate() {
        println!();
        println!("=== CAPTURE PACKET {} ===", index + 1);

        println!("Timestamp: {}.{:06}", record.seconds, record.microseconds,);

        println!(
            "Captured: {} | Original: {} | Link type: {}",
            record.captured_length, record.original_length, record.link_type,
        );

        let protocol = match record.link_type {
            1 => Some("ethernet"),

            12 | 101 => match record.data.first().map(|byte| byte >> 4) {
                Some(4) => Some("ipv4"),
                Some(6) => Some("ipv6"),
                _ => None,
            },

            228 => Some("ipv4"),
            229 => Some("ipv6"),

            _ => None,
        };

        if let Some(protocol) = protocol {
            match workbench::inspect(protocol, &record.data) {
                Ok(output) => println!("{output}"),

                Err(error) => {
                    println!("[WARNING] Analysis failed: {error}");

                    println!(
                        "{}",
                        rscapy_packet::analysis::display::hexdump(&record.data, 256,),
                    );
                }
            }
        } else {
            println!("[INFO] Unsupported capture link type");
        }
    }

    Ok(())
}
