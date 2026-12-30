use crate::{write_help, write_line, write_stdout};
use rscapy_packet::{
    analysis::display,
    standard::{dns, options, unified, workbench},
};

pub fn execute(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("conf") => preferences(&args[1..]),
        Some("wireless-info") if args.len() == 1 => write_line(rscapy_pcap::wireless::summary()),
        Some("monitor-capture") => monitor_capture(&args[1..]),
        Some("protocol-info") => {
            let [_, name] = args else {
                return Err("Usage: protocol-info NAME".into());
            };
            let catalog = rscapy_packet::standard::catalog::Catalog::current()?;
            write_line(
                catalog
                    .protocol_info(name)
                    .map_err(|e| e.to_string())?
                    .describe(),
            )
        }
        Some("protocol-list") => {
            let registry = unified::registry()?;

            for protocol in registry.list() {
                write_line(format_args!("{} | {}", protocol.id.as_str(), protocol.name))?;
            }

            write_line(format_args!("Registered protocols: {}", registry.len()))
        }

        Some("inspect-unified") => {
            let protocol = args.get(1).ok_or("Usage: inspect-unified PROTOCOL HEX")?;

            let bytes = workbench::parse_hex(&args[2..].join(" "))?;

            let (packet, report) = unified::inspect(protocol, &bytes)?;

            write_line(display::summary(&report))?;
            write_line(display::tree(&report))?;

            for layer in &packet.layers {
                if layer.protocol.as_str() == "dns" {
                    let end = layer.offset + layer.length;

                    if let Some(data) = bytes.get(layer.offset..end) {
                        let message = dns::parse(data)?;

                        write_line(dns::render(&message))?;
                    }
                }
            }

            write_line(display::diagnose(&report))?;
            write_line(display::hexdump(&bytes, 4096))
        }

        Some("decode-options") => {
            let protocol = args.get(1).ok_or("Usage: decode-options PROTOCOL HEX")?;

            let bytes = workbench::parse_hex(&args[2..].join(" "))?;

            write_stdout(options::render(protocol, &bytes)?)
        }

        Some("unified-help") => write_help(&[
            "protocol-list",
            "conf [KEY | help KEY | search TEXT | diff | profiles | switch PROFILE | set KEY VALUE | reset]",
            "wireless-info (local observations only)",
            "monitor-capture --authorized IFACE COUNT NEW.pcapng (existing monitor interface only)",
            "protocol-info NAME",
            "script-eval [--scapy-views] [--wireshark-packets-once | --wireshark-file-once PATH] SCRIPT",
            "--scapy-views  Open Dracula with Scapy-style script views",
            "inspect-unified PROTOCOL HEX",
            "decode-options tcp HEX",
            "decode-options ipv4 HEX",
        ]),

        _ => Err("Unknown unified command".into()),
    }
}

pub fn inspect_ipv6_ext(args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err("Usage: inspect-ipv6-ext HEX".into());
    }

    let data = rscapy_packet::standard::workbench::parse_hex(&args[0])?;

    let chain = rscapy_packet::standard::ipv6_extensions::parse(&data)?;

    write_stdout(rscapy_packet::standard::ipv6_extensions::render(&chain))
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

    write_line(construction::hex(&result))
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

    write_line(construction::hex(&output))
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

    write_line(construction::hex(&result))
}

pub fn compare_packets(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{lifecycle, workbench};

    if args.len() != 2 {
        return Err("Usage: packet-compare BEFORE_HEX AFTER_HEX".into());
    }

    let before = workbench::parse_hex(&args[0])?;

    let after = workbench::parse_hex(&args[1])?;

    let result = lifecycle::compare(&before, &after, 256);

    write_stdout(lifecycle::render_difference(&result))
}

pub fn remove_layer(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{construction, lifecycle::PacketDocument, workbench};

    if args.len() != 3 {
        return Err("Usage: packet-remove-layer PROTOCOL HEX INDEX".into());
    }

    let bytes = workbench::parse_hex(&args[1])?;

    let index = args[2]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let mut packet = PacketDocument::new(bytes, 65535)?;

    packet.remove_layer_raw(&args[0], index)?;

    write_line(construction::hex(packet.bytes()))
}

pub fn insert_before_layer(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{construction, lifecycle::PacketDocument, workbench};

    if args.len() != 4 {
        return Err("Usage: packet-insert-layer PROTOCOL HEX INDEX INSERT_HEX".into());
    }

    let bytes = workbench::parse_hex(&args[1])?;

    let index = args[2]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let addition = workbench::parse_hex(&args[3])?;

    let mut packet = PacketDocument::new(bytes, 65535)?;

    packet.insert_before_layer_raw(&args[0], index, &addition)?;

    write_line(construction::hex(packet.bytes()))
}

pub fn ipv6_extension_add(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{
        construction,
        layer_engine::{self, ExtensionType},
        workbench,
    };

    if args.len() != 2 {
        return Err("Usage: ipv6-ext-add HEX hop|destination".into());
    }

    let data = workbench::parse_hex(&args[0])?;

    let kind = match args[1].as_str() {
        "hop" => ExtensionType::HopByHop,

        "destination" => ExtensionType::Destination,

        _ => return Err("Unknown extension type".into()),
    };

    let result = layer_engine::insert_empty_extension(&data, kind)?;

    write_line(construction::hex(&result))
}

pub fn ipv6_extension_remove(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{construction, layer_engine, workbench};

    if args.len() != 2 {
        return Err("Usage: ipv6-ext-remove HEX INDEX".into());
    }

    let data = workbench::parse_hex(&args[0])?;

    let index = args[1]
        .parse::<usize>()
        .map_err(|error| error.to_string())?;

    let result = layer_engine::remove_extension(&data, index)?;

    write_line(construction::hex(&result))
}

pub fn resolve_packet_dependencies(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::{
        construction,
        dependency::ResolutionPolicy,
        dependency_ip::{ExplicitIpv4Udp, resolve_ipv4_udp},
        workbench,
    };

    if args.is_empty() || args.len() > 5 {
        return Err(
            "Usage: packet-resolve HEX [ip-length=N] [ip-checksum=N] [udp-length=N] [udp-checksum=N]".into()
        );
    }

    let bytes = workbench::parse_hex(&args[0])?;

    let mut explicit = ExplicitIpv4Udp::default();

    for argument in &args[1..] {
        let (name, text) = argument.split_once("=").ok_or("Expected FIELD=VALUE")?;

        let value = if let Some(hex) = text.strip_prefix("0x") {
            u16::from_str_radix(hex, 16)
        } else {
            text.parse::<u16>()
        }
        .map_err(|error| error.to_string())?;

        let field = match name {
            "ip-length" => &mut explicit.ip_length,

            "ip-checksum" => &mut explicit.ip_checksum,

            "udp-length" => &mut explicit.udp_length,

            "udp-checksum" => &mut explicit.udp_checksum,

            _ => {
                return Err(format!("Unknown dependency field: {name}"));
            }
        };

        if field.is_some() {
            return Err("Duplicate explicit field".into());
        }

        *field = Some(value);
    }

    let output = resolve_ipv4_udp(&bytes, explicit, ResolutionPolicy::PreserveExplicit)?;

    write_line(construction::hex(&output.bytes))
}

pub fn interactive_workbench(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::workbench;

    match args {
        [] => rscapy_tui::packet_workbench::launch(None),

        [protocol, hex] => rscapy_tui::packet_workbench::launch(Some((
            protocol.as_str(),
            workbench::parse_hex(hex)?,
        ))),

        _ => Err("Usage: workbench [PROTOCOL HEX]".into()),
    }
}

pub fn workbench_command(args: &[String]) -> Result<(), String> {
    use rscapy_packet::standard::interactive::Workbench;

    if args.len() < 3 {
        return Err("Usage: workbench-command PROTOCOL HEX COMMAND".into());
    }

    let mut workbench = Workbench::default();

    workbench.execute(&format!("load {} {}", args[0], args[1]))?;

    let result = workbench.execute(&args[2..].join(" "))?;

    write_line(result)
}

pub fn native_script(args: &[String]) -> Result<(), String> {
    use std::{cell::OnceCell, rc::Rc};

    const USAGE: &str = "Usage: script-eval [--scapy-views] [--wireshark-packets-once | --wireshark-file-once PATH] SCRIPT";
    enum Viewer<'a> {
        Disabled,
        Packets,
        File(&'a str),
    }
    let (source, flags) = args.split_last().ok_or(USAGE)?;
    if matches!(
        source.as_str(),
        "--scapy-views" | "--wireshark-packets-once" | "--wireshark-file-once"
    ) {
        return Err(USAGE.into());
    }
    let scapy = flags.first().is_some_and(|s| s == "--scapy-views");
    let viewer = match &flags[usize::from(scapy)..] {
        [] => Viewer::Disabled,
        [option] if option == "--wireshark-packets-once" => Viewer::Packets,
        [option, path]
            if option == "--wireshark-file-once" && !path.is_empty() && !path.starts_with("--") =>
        {
            Viewer::File(path)
        }
        _ => return Err(USAGE.into()),
    };

    if source.len() > 262144 {
        return Err("Script size limit exceeded".into());
    }

    let config = rscapy_script::config::Config::startup();
    let mut runtime = if scapy {
        rscapy_script::evaluator::ScriptEngine::with_scapy_config(config)
    } else {
        rscapy_script::evaluator::ScriptEngine::with_config(config)
    };
    match viewer {
        Viewer::File(path) => runtime.authorize_wireshark_once(path),
        Viewer::Packets => runtime.authorize_wireshark_packets_once(),
        Viewer::Disabled => (),
    }

    // Rhai's output callbacks return (), so retain the first write error
    // until evaluation returns. Stream messages without collecting script output.
    let failure = Rc::new(OnceCell::new());
    let sink = Rc::clone(&failure);
    runtime.on_output(move |message| {
        if sink.get().is_none()
            && let Err(error) = write_line(message)
        {
            let _ = sink.set(error);
        }
    });
    let result = runtime.eval(source)?;
    if let Some(error) = failure.get() {
        return Err(error.clone());
    }

    write_line(result)
}

fn preferences(args: &[String]) -> Result<(), String> {
    let config = rscapy_script::config::Config::startup();
    let warning = config.warning();
    if !warning.is_empty() {
        eprintln!("Configuration: {warning}");
    }
    // Mutations may already have autosaved. A recovered store still needs repair.
    let save_if_dirty = || {
        if config.dirty() {
            config.save()
        } else {
            Ok(())
        }
    };
    let output = match args {
        [] => config.describe(),
        [op] if op == "diff" => config.diff(),
        [op] if op == "profiles" => config.profiles().join("\n"),
        [op, key] if op == "help" => config.help(key),
        [op, term] if op == "search" => config.search(term),
        [op] if op == "reset" => {
            config.reset()?;
            save_if_dirty()?;
            config.describe()
        }
        [op, name] if op == "switch" => {
            config.switch(name)?;
            save_if_dirty()?;
            config.profile()
        }
        [op, key, value] if op == "set" => {
            if key == "monitor" {
                return Err("monitor is session-only; use an explicitly authorized capture".into());
            }
            config.set(key, value)?;
            save_if_dirty()?;
            config.help(key)
        }
        [key] => match rscapy_script::config_catalog::get(key) {
            Some(value) => value,
            None => config.get(key)?,
        },
        _ => return Err("Invalid conf arguments; see unified-help".into()),
    };
    write_line(output)
}

fn monitor_capture(args: &[String]) -> Result<(), String> {
    use std::{path::Path, sync::atomic::AtomicBool};
    let [flag, iface, count, file] = args else {
        return Err("Expected monitor-capture --authorized IFACE COUNT NEW.pcap[ng]".into());
    };
    if flag != "--authorized" {
        return Err("Explicit capture authorization required".into());
    }
    let path = Path::new(file);
    if path.try_exists().map_err(|e| e.to_string())? {
        return Err("Output already exists".into());
    }
    let ng = match path.extension().and_then(|e| e.to_str()) {
        Some("pcapng") => true,
        Some("pcap") => false,
        _ => return Err("Expected .pcap or .pcapng".into()),
    };
    let config = rscapy_script::config::Config::startup();
    if !config.warning().is_empty() {
        return Err(config.warning());
    }
    let settings = config.snapshot();
    let result = rscapy_pcap::live::capture_configured(
        iface,
        &settings.filter,
        count.parse().map_err(|_| "Invalid count")?,
        settings.timeout_ms,
        &AtomicBool::new(false),
        settings.snaplen,
        true,
    )?;
    if result.capture.is_empty() {
        return Err(format!("{:?}: no frames; no output written", result.end));
    }
    if ng {
        result.capture.write_pcapng(path)?
    } else {
        result.capture.write_pcap(path)?
    }
    write_line(format_args!(
        "{:?}: {} records, DLT {}",
        result.end,
        result.capture.len(),
        result.capture.records()[0].link_type
    ))
}

#[cfg(test)]
mod tests {
    use rscapy_packet::standard::{catalog::Catalog, framework::Framework};

    #[test]
    fn cli_and_workspace_share_the_scoped_configuration() {
        let mut catalog = Catalog::standard().unwrap();
        catalog.register_alias("local_header", "udp").unwrap();
        let args = [
            "inspect-unified".into(),
            "local_header".into(),
            "0001000200080000".into(),
        ];
        assert!(super::execute(&args).is_err());
        Framework::new(catalog).unwrap().run(|| {
            super::execute(&args).unwrap();
            let mut app = rscapy_tui::unified_runtime::UnifiedApp::new();
            app.replace_source(
                r#"let pkt = packet_hex("local_header", "0001000200080000"); pkt.show()"#,
            );
            app.execute();
            assert!(app.output().contains("sport"), "{}", app.output());
            assert!(app.inspector().contains("sport"));
        });
        assert!(super::execute(&args).is_err());
    }
}
