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

pub fn inspect_ipv6_ext(args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err("Usage: inspect-ipv6-ext HEX".into());
    }

    let data = rscapy_packet::standard::workbench::parse_hex(&args[0])?;

    let chain = rscapy_packet::standard::ipv6_extensions::parse(&data)?;

    print!(
        "{}",
        rscapy_packet::standard::ipv6_extensions::render(&chain)
    );

    Ok(())
}

pub fn edit_packet(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{construction, manipulation, workbench};

    if args.len() != 4 {
        return Err("Usage: packet-edit HEX OFFSET LENGTH REPLACEMENT_HEX".into());
    }

    let original = workbench::parse_hex(&args[0])?;

    let offset = args[1]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let length = args[2]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let replacement = if args[3] == "-" {
        Vec::new()
    } else {
        workbench::parse_hex(&args[3])?
    };

    let result = manipulation::replace_bytes(&original, offset, length, &replacement, 65535)?;

    println!("{}", construction::hex(&result));

    Ok(())
}

pub fn normalize_ip(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{
        construction,
        normalize::{self, UdpChecksum},
        workbench,
    };

    if args.len() != 1 {
        return Err("Usage: packet-normalize HEX".into());
    }

    let data = workbench::parse_hex(&args[0])?;

    let output = normalize::normalize(&data, UdpChecksum::Calculate)?;

    println!("{}", construction::hex(&output));

    Ok(())
}

pub fn set_packet_field(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{construction, manipulation, workbench};

    if args.len() != 4 {
        return Err("Usage: packet-set HEX LAYER FIELD VALUE".into());
    }

    let data = workbench::parse_hex(&args[0])?;

    let layer = args[1]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let value = if let Some(hex) = args[3].strip_prefix("0x") {
        u128::from_str_radix(hex, 16)
    } else {
        args[3].parse::<u128>()
    }
    .map_err(|error| error.to_string())?;

    let result = manipulation::edit_unsigned_ip(&data, layer, &args[2], value)?;

    println!("{}", construction::hex(&result));

    Ok(())
}
