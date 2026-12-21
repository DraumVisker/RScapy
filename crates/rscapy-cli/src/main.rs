#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    if std::env::args_os().len() == 1 {
        match rscapy_tui::unified_runtime::launch() {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                eprintln!("RScapy TUI: {error}");
                std::process::exit(1);
            }
        }
    }

    {
        let args: Vec<String> = std::env::args().skip(1).collect();

        if args.first().is_some_and(|arg| arg == "script-eval") {
            match unified_cli::native_script(&args[1..]) {
                Ok(()) => std::process::exit(0),

                Err(error) => {
                    eprintln!("{error}");

                    std::process::exit(1);
                }
            }
        }
    }

    {
        let arguments: Vec<String> = std::env::args().skip(1).collect();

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
        let arguments: Vec<String> = std::env::args().skip(1).collect();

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
        let arguments: Vec<String> = std::env::args().skip(1).collect();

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
        let arguments: Vec<String> = std::env::args().skip(1).collect();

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
        let arguments: Vec<String> = std::env::args().skip(1).collect();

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
        let edit_args: Vec<String> = std::env::args().skip(1).collect();

        if edit_args.first().map(String::as_str) == Some("packet-edit") {
            match unified_cli::edit_packet(&edit_args[1..]) {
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
        let ext_args: Vec<String> = std::env::args().skip(1).collect();

        if ext_args.first().map(String::as_str) == Some("inspect-ipv6-ext") {
            match unified_cli::inspect_ipv6_ext(&ext_args[1..]) {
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

    let unified_args = std::env::args().skip(1).collect::<Vec<_>>();

    if matches!(
        unified_args.first().map(String::as_str),
        Some("protocol-list" | "inspect-unified" | "decode-options" | "unified-help")
    ) {
        return match unified_cli::execute(&unified_args) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let advanced_args = std::env::args().skip(1).collect::<Vec<_>>();

    if matches!(
        advanced_args.first().map(String::as_str),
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
        return match advanced_cli::execute(&advanced_args) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let construction_arguments = std::env::args().skip(1).collect::<Vec<_>>();

    if matches!(
        construction_arguments.first().map(String::as_str),
        Some("build-dns" | "build-ipv4-udp" | "builder-help")
    ) {
        return match builder_cli::execute(&construction_arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let analysis_arguments = std::env::args().skip(1).collect::<Vec<_>>();

    if matches!(
        analysis_arguments.first().map(String::as_str),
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
        return match analysis_cli::execute(&analysis_arguments) {
            Ok(()) => std::process::ExitCode::SUCCESS,

            Err(error) => {
                eprintln!("Error: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let command = std::env::args().nth(1).unwrap_or_else(|| "tui".into());

    match command.as_str() {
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
            println!("  rscapy tui        Interactive workbench");
            println!("  rscapy shell      Interactive REPL");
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
