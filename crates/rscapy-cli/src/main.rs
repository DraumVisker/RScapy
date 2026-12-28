#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_none_or(|arg| arg != "--profile") {
        return dispatch(&args);
    }
    match args
        .get(1)
        .ok_or_else(|| "Usage: rscapy --profile PATH [COMMAND]".to_owned())
        .and_then(|path| load_profile(path))
    {
        Ok(framework) => framework.run(|| dispatch(&args[2..])),
        Err(error) => {
            eprintln!("Profile: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn load_profile(path: &str) -> Result<rscapy_packet::standard::framework::Framework, String> {
    use rscapy_packet::standard::{catalog::Catalog, framework::Framework, profile::MAX_BYTES};
    use std::{fs, io::Read};
    if !fs::metadata(path).map_err(|e| e.to_string())?.is_file() {
        return Err("Expected a regular file".into());
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Expected a regular file".into());
    }
    let mut text = String::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    let mut catalog = Catalog::standard()?;
    catalog.apply_profile(&text)?;
    Framework::new(catalog)
}

fn dispatch(arguments: &[String]) -> std::process::ExitCode {
    if arguments.is_empty() || matches!(arguments, [arg] if arg == "--scapy-views") {
        let result = if arguments.is_empty() {
            rscapy_tui::unified_runtime::launch()
        } else {
            rscapy_tui::unified_runtime::launch_with_scapy_views()
        };
        match result {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                eprintln!("RScapy TUI: {error}");
                std::process::exit(1);
            }
        }
    }

    {
        if arguments.first().is_some_and(|arg| arg == "script-eval") {
            match unified_cli::native_script(&arguments[1..]) {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        let result = match arguments.first().map(String::as_str) {
            Some("workbench") => Some(unified_cli::interactive_workbench(&arguments[1..])),

            Some("workbench-command") => Some(unified_cli::workbench_command(&arguments[1..])),

            _ => None,
        };

        if let Some(result) = result {
            match result {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        if arguments
            .first()
            .is_some_and(|argument| argument == "packet-resolve")
        {
            match unified_cli::resolve_packet_dependencies(&arguments[1..]) {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        let result = match arguments.first().map(String::as_str) {
            Some("ipv6-ext-add") => Some(unified_cli::ipv6_extension_add(&arguments[1..])),

            Some("ipv6-ext-remove") => Some(unified_cli::ipv6_extension_remove(&arguments[1..])),

            _ => None,
        };

        if let Some(result) = result {
            match result {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        let result = match arguments.first().map(String::as_str) {
            Some("packet-compare") => Some(unified_cli::compare_packets(&arguments[1..])),

            Some("packet-remove-layer") => Some(unified_cli::remove_layer(&arguments[1..])),

            Some("packet-insert-layer") => Some(unified_cli::insert_before_layer(&arguments[1..])),

            _ => None,
        };

        if let Some(result) = result {
            match result {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        let result = match arguments.first().map(String::as_str) {
            Some("packet-normalize") => Some(unified_cli::normalize_ip(&arguments[1..])),

            Some("packet-set") => Some(unified_cli::set_packet_field(&arguments[1..])),

            _ => None,
        };

        if let Some(result) = result {
            match result {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        if arguments.first().map(String::as_str) == Some("packet-edit") {
            match unified_cli::edit_packet(&arguments[1..]) {
                Ok(()) => {
                    std::process::exit(0);
                }

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        if arguments.first().map(String::as_str) == Some("inspect-ipv6-ext") {
            match unified_cli::inspect_ipv6_ext(&arguments[1..]) {
                Ok(()) => {
                    std::process::exit(0);
                }

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    if matches!(
        arguments.first().map(String::as_str),
        Some(
            "conf"
                | "wireless-info"
                | "monitor-capture"
                | "protocol-info"
                | "protocol-list"
                | "inspect-unified"
                | "decode-options"
                | "unified-help"
        )
    ) {
        return match unified_cli::execute(arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    if matches!(
        arguments.first().map(String::as_str),
        Some(
            "build-ethernet"
                | "build-vlan"
                | "build-ipv4-tcp"
                | "build-ipv6-udp"
                | "field"
                | "inspect-json"
                | "browse"
                | "advanced-help"
        )
    ) {
        return match advanced_cli::execute(arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    if matches!(
        arguments.first().map(String::as_str),
        Some("build-dns" | "build-ipv4-udp" | "builder-help")
    ) {
        return match builder_cli::execute(arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    if matches!(
        arguments.first().map(String::as_str),
        Some(
            "inspect"
                | "inspect-pcap"
                | "analysis-help"
                | "graph-packet"
                | "graph-pcap"
                | "chart-pcap"
                | "pdfdump"
                | "psdump"
        )
    ) {
        return match analysis_cli::execute(arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let command = arguments[0].as_str();

    match command {
        "shell" => {
            if let Err(error) = rscapy_shell::editor::run() {
                eprintln!("RScapy: {error}");
                return std::process::ExitCode::FAILURE;
            }
        }

        "tui" | "workbench" => {
            if let Err(error) = rscapy_tui::run() {
                eprintln!("RScapy TUI: {error}");
                return std::process::ExitCode::FAILURE;
            }
        }

        "--version" | "version" => {
            println!("RScapy {}", env!("CARGO_PKG_VERSION"));
        }

        "--help" | "help" => {
            println!("RScapy Network Framework");
            println!("  rscapy [--profile PATH] protocol-info NAME    Show codec details");
            println!("  rscapy tui        Interactive workbench");
            println!("  rscapy shell      Interactive REPL");
            println!("  rscapy conf       Settings; see unified-help for profiles and persistence");
            println!("  rscapy wireless-info    Read-only wireless inventory");
            println!("  rscapy version    Version information");
            println!("  rscapy help       Command reference");
        }

        _ => {
            eprintln!("Unknown command: {command}");
            return std::process::ExitCode::FAILURE;
        }
    }

    std::process::ExitCode::SUCCESS
}

mod analysis_cli;

mod builder_cli;

mod advanced_cli;

mod unified_cli;
