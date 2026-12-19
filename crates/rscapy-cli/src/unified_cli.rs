use rscapy_packet::{
    analysis::display,
    standard::{dns, options, unified, workbench},
};

pub fn execute(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("protocol-list") => {
            let registry = unified::registry()?;

            for protocol in registry.list() {
                println!("{} | {}", protocol.id.as_str(), protocol.name,);
            }

            println!("Registered protocols: {}", registry.len());

            Ok(())
        }

        Some("inspect-unified") => {
            let protocol = args.get(1).ok_or("Usage: inspect-unified PROTOCOL HEX")?;

            let bytes = workbench::parse_hex(&args[2..].join(" "))?;

            let (packet, report) = unified::inspect(protocol, &bytes)?;

            println!("{}", display::summary(&report));
            println!("{}", display::tree(&report));

            for layer in &packet.layers {
                if layer.protocol.as_str() == "dns" {
                    let end = layer.offset + layer.length;

                    if let Some(data) = bytes.get(layer.offset..end) {
                        let message = dns::parse(data)?;

                        println!("{}", dns::render(&message));
                    }
                }
            }

            println!("{}", display::diagnose(&report));
            println!("{}", display::hexdump(&bytes, 4096));

            Ok(())
        }

        Some("decode-options") => {
            let protocol = args.get(1).ok_or("Usage: decode-options PROTOCOL HEX")?;

            let bytes = workbench::parse_hex(&args[2..].join(" "))?;

            print!("{}", options::render(protocol, &bytes)?);

            Ok(())
        }

        Some("unified-help") => {
            println!("protocol-list");
            println!("inspect-unified PROTOCOL HEX");
            println!("decode-options tcp HEX");
            println!("decode-options ipv4 HEX");

            Ok(())
        }

        _ => Err("Unknown unified command".into()),
    }
}
