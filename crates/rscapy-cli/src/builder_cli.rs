use rscapy_packet::standard::{construction, workbench};

use std::net::Ipv4Addr;

pub fn execute(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("build-dns") => {
            if args.len() != 3 {
                return Err("Usage: build-dns NAME QTYPE".into());
            }

            let qtype = args[2].parse::<u16>().map_err(|error| error.to_string())?;

            let packet = construction::dns_query(&args[1], qtype)?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        Some("build-ipv4-udp") => {
            if args.len() < 5 {
                return Err("Usage: build-ipv4-udp SRC DST SPORT DPORT HEX".into());
            }

            let source = args[1]
                .parse::<Ipv4Addr>()
                .map_err(|error| error.to_string())?;

            let destination = args[2]
                .parse::<Ipv4Addr>()
                .map_err(|error| error.to_string())?;

            let sport = args[3].parse::<u16>().map_err(|error| error.to_string())?;

            let dport = args[4].parse::<u16>().map_err(|error| error.to_string())?;

            let payload = if args.len() > 5 {
                workbench::parse_hex(&args[5..].join(" "))?
            } else {
                Vec::new()
            };

            let packet = construction::ipv4_udp(source, destination, sport, dport, &payload)?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        Some("builder-help") => {
            println!("build-dns NAME QTYPE");
            println!("build-ipv4-udp SRC DST SPORT DPORT HEX");

            Ok(())
        }

        _ => Err("Unknown builder command".into()),
    }
}
