use std::{fs, process::Command};

const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/pcap/analysis-arp.pcap"
);
const ARP: &str = "0001080006040001020000000001c000020a000000000000c0000201";

fn run(args: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_rscapy"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    String::from_utf8(if success {
        output.stdout
    } else {
        output.stderr
    })
    .unwrap()
}

#[test]
fn analysis_help_lists_chart_and_layout_commands() {
    let help = run(&["analysis-help"], true);
    for usage in [
        "chart-pcap PATH VIEW [FORMAT] [PARAMETER] [COUNT]",
        "pdfdump PROTOCOL HEX OUTPUT",
        "psdump PROTOCOL HEX OUTPUT",
    ] {
        assert!(help.contains(usage));
    }
}

#[test]
fn charts_use_text_by_default_and_accept_parameters_and_prefixes() {
    let default = run(&["chart-pcap", CAPTURE, "histogram"], true);
    assert!(default.contains("Packet size histogram"));
    assert_eq!(
        default,
        run(
            &["chart-pcap", CAPTURE, "histogram", "text", "-", "1"],
            true
        )
    );
    let svg = run(&["chart-pcap", CAPTURE, "histogram", "svg", "10"], true);
    assert!(svg.contains("<svg") && svg.contains("40-49"));
    for count in ["0", "33", "abc"] {
        run(
            &["chart-pcap", CAPTURE, "length", "text", "-", count],
            false,
        );
    }
    run(
        &["chart-pcap", CAPTURE, "protocols", "text", "extra"],
        false,
    );
    run(&["chart-pcap", CAPTURE, "length", "html"], false);
    assert!(run(&["chart-pcap", CAPTURE], false).contains("Usage: chart-pcap"));
}

#[test]
fn layout_exports_validate_input_and_do_not_overwrite_files() {
    for (kind, header) in [("pdfdump", "%PDF-"), ("psdump", "%!PS-")] {
        let path = std::env::temp_dir().join(format!("rscapy-{kind}-{}", std::process::id()));
        let output = path.to_str().unwrap();
        assert!(run(&[kind, "arp", ARP], false).contains("Usage:"));
        run(&[kind, "arp", "zz", output], false);
        assert!(!path.exists());
        run(&[kind, "arp", ARP, output], true);
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(header.as_bytes()));
        run(&[kind, "arp", ARP, output], false);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn explicit_profile_is_bounded_and_process_local() {
    let path = std::env::temp_dir().join(format!("rscapy-profile-{}", std::process::id()));
    let file = path.to_str().unwrap();
    let args = ["--profile", file, "protocol-info", "local_udp"];
    run(&["--profile"], false);
    run(&args, false);
    fs::File::create_new(&path).unwrap();
    fs::write(&path, "rscapy-profile\t1\nalias\tlocal_udp\tudp\n").unwrap();
    assert!(run(&args, true).contains("Alias: local_udp"));
    assert!(
        run(
            &[
                "--profile",
                file,
                "script-eval",
                "protocol_info(\"local_udp\")"
            ],
            true
        )
        .contains("Encoding: yes")
    );
    run(&args[2..], false);
    for invalid in ["rscapy-profile\t2\n".to_owned(), "x".repeat(1_048_577)] {
        fs::write(&path, invalid).unwrap();
        run(&["--profile", file, "protocol-list"], false);
    }
    fs::remove_file(path).unwrap();
}
