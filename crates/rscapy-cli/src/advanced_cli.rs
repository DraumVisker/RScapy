use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use rscapy_packet::standard::{advanced_builder as builder, construction, selection, workbench};

fn arg(args: &[String], index: usize) -> Result<&str, String> {
    args.get(index)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing argument {index}"))
}

fn port(args: &[String], index: usize) -> Result<u16, String> {
    arg(args, index)?
        .parse::<u16>()
        .map_err(|error| error.to_string())
}

fn payload(args: &[String], index: usize) -> Result<Vec<u8>, String> {
    if args.len() <= index {
        return Ok(Vec::new());
    }

    workbench::parse_hex(&args[index..].join(" "))
}

fn mac(value: &str) -> Result<[u8; 6], String> {
    let bytes = workbench::parse_hex(value)?;

    bytes
        .try_into()
        .map_err(|_| "MAC address must contain six bytes".into())
}

fn link_protocol(link: i32, data: &[u8]) -> Option<&'static str> {
    match link {
        1 => Some("ethernet"),
        228 => Some("ipv4"),
        229 => Some("ipv6"),

        12 | 101 => match data.first().map(|byte| byte >> 4) {
            Some(4) => Some("ipv4"),
            Some(6) => Some("ipv6"),
            _ => None,
        },

        _ => None,
    }
}

fn browse(path: &str) -> Result<(), String> {
    let packets = rscapy_pcap::reader::read_capture(Path::new(path), 1000, 32 * 1024 * 1024)
        .map_err(|error| error.to_string())?;

    println!("RScapy Offline Capture Browser");

    println!("Loaded {} packets; limit 1000", packets.len(),);

    println!("Commands: list, open INDEX, field INDEX LAYER NAME, quit");

    loop {
        print!("capture> ");

        io::stdout().flush().map_err(|error| error.to_string())?;

        let mut line = String::new();

        let count = io::stdin()
            .read_line(&mut line)
            .map_err(|error| error.to_string())?;

        if count == 0 {
            break;
        }

        let args = line.split_whitespace().collect::<Vec<_>>();

        match args.as_slice() {
            ["quit"] | ["exit"] => break,

            ["list"] => {
                for (index, packet) in packets.iter().enumerate() {
                    let protocol =
                        link_protocol(packet.link_type, &packet.data).unwrap_or("unknown");

                    println!(
                        "{index:5} | {:6} bytes | {protocol}",
                        packet.captured_length,
                    );
                }
            }

            ["open", index] => {
                let packet = index
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| packets.get(index));

                let Some(packet) = packet else {
                    println!("Invalid packet index");
                    continue;
                };

                let Some(protocol) = link_protocol(packet.link_type, &packet.data) else {
                    println!("Unsupported link type");
                    continue;
                };

                match workbench::inspect(protocol, &packet.data) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Error: {error}"),
                }
            }

            ["field", index, layer, name] => {
                let packet = index
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| packets.get(index));

                let Some(packet) = packet else {
                    println!("Invalid packet index");
                    continue;
                };

                let Ok(layer) = layer.parse::<usize>() else {
                    println!("Invalid layer index");
                    continue;
                };

                let Some(protocol) = link_protocol(packet.link_type, &packet.data) else {
                    println!("Unsupported link type");
                    continue;
                };

                match selection::field(protocol, &packet.data, layer, name) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Error: {error}"),
                }
            }

            _ => println!("Commands: list, open INDEX, field INDEX LAYER NAME, quit"),
        }
    }

    Ok(())
}

pub fn execute(args: &[String]) -> Result<(), String> {
    match arg(args, 0)? {
        "build-ethernet" => {
            let source = mac(arg(args, 1)?)?;
            let destination = mac(arg(args, 2)?)?;

            let ethertype =
                u16::from_str_radix(arg(args, 3)?, 16).map_err(|error| error.to_string())?;

            let packet = builder::ethernet(source, destination, ethertype, &payload(args, 4)?)?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        "build-vlan" => {
            let identifier = port(args, 1)?;

            let ethertype =
                u16::from_str_radix(arg(args, 2)?, 16).map_err(|error| error.to_string())?;

            let packet = builder::vlan(0, false, identifier, ethertype, &payload(args, 3)?)?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        "build-ipv4-tcp" => {
            let source = arg(args, 1)?
                .parse::<Ipv4Addr>()
                .map_err(|error| error.to_string())?;

            let destination = arg(args, 2)?
                .parse::<Ipv4Addr>()
                .map_err(|error| error.to_string())?;

            let segment = builder::tcp(
                builder::Network::Ipv4 {
                    source,
                    destination,
                },
                builder::TcpConfig {
                    source_port: port(args, 3)?,
                    destination_port: port(args, 4)?,
                    ..builder::TcpConfig::default()
                },
                &[],
                &payload(args, 5)?,
            )?;

            let packet = builder::ipv4(
                builder::Ipv4Config {
                    source,
                    destination,
                    protocol: 6,
                    ttl: 64,
                    identification: 0,
                    flags_fragment: 0,
                    checksum: builder::ChecksumMode::Automatic,
                },
                &[],
                &segment,
            )?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        "build-ipv6-udp" => {
            let source = arg(args, 1)?
                .parse::<Ipv6Addr>()
                .map_err(|error| error.to_string())?;

            let destination = arg(args, 2)?
                .parse::<Ipv6Addr>()
                .map_err(|error| error.to_string())?;

            let datagram = builder::udp(
                builder::Network::Ipv6 {
                    source,
                    destination,
                },
                builder::UdpConfig {
                    source_port: port(args, 3)?,
                    destination_port: port(args, 4)?,
                    checksum: builder::ChecksumMode::Automatic,
                },
                &payload(args, 5)?,
            )?;

            let packet = builder::ipv6(source, destination, 17, 64, &datagram)?;

            println!("{}", construction::hex(&packet));

            Ok(())
        }

        "field" => {
            let protocol = arg(args, 1)?;

            let layer = arg(args, 2)?
                .parse::<usize>()
                .map_err(|error| error.to_string())?;

            let name = arg(args, 3)?;

            let bytes = payload(args, 4)?;

            println!("{}", selection::field(protocol, &bytes, layer, name,)?);

            Ok(())
        }

        "browse" => browse(arg(args, 1)?),

        "inspect-json" => {
            let protocol = arg(args, 1)?;
            let bytes = payload(args, 2)?;

            let report = selection::report(protocol, &bytes)?;

            let layers = report
                .layers
                .iter()
                .map(|layer| {
                    let fields = layer
                        .fields
                        .iter()
                        .filter(|field| !field.name.starts_with(char::from(95)))
                        .map(|field| {
                            serde_json::json!({
                                "name": field.name,
                                "value": rscapy_packet::analysis::display::format_value(
                                    &field.value
                                ),
                                "span": field.span.map(|span| {
                                    serde_json::json!({
                                        "bit_offset": span.bit_offset,
                                        "bit_length": span.bit_length,
                                    })
                                }),
                            })
                        })
                        .collect::<Vec<_>>();

                    serde_json::json!({
                        "protocol": layer.protocol,
                        "offset": layer.offset,
                        "length": layer.length,
                        "fields": fields,
                    })
                })
                .collect::<Vec<_>>();

            let findings = report
                .findings
                .iter()
                .map(|finding| {
                    serde_json::json!({
                        "severity": format!("{:?}", finding.severity),
                        "code": finding.code,
                        "message": finding.message,
                        "suggestion": finding.suggestion,
                        "offset": finding.offset,
                    })
                })
                .collect::<Vec<_>>();

            let result = serde_json::json!({
                "captured_length": bytes.len(),
                "analyzed_length": report.captured_length,
                "payload_length": report.payload_length,
                "layers": layers,
                "findings": findings,
                "hex": construction::hex(&bytes),
            });

            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
            );

            Ok(())
        }

        "advanced-help" => {
            println!("build-ethernet SRC DST ETHERTYPE HEX");
            println!("build-vlan VLAN_ID ETHERTYPE HEX");
            println!("build-ipv4-tcp SRC DST SPORT DPORT HEX");
            println!("build-ipv6-udp SRC DST SPORT DPORT HEX");
            println!("field PROTOCOL LAYER FIELD HEX");
            println!("inspect-json PROTOCOL HEX");
            println!("browse PCAP");
            println!("All commands operate offline.");

            Ok(())
        }

        _ => Err("Unknown advanced command".into()),
    }
}
