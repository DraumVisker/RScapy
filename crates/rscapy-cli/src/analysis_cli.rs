use rscapy_packet::{
    analysis::graph::PacketGraph,
    standard::{catalog::Catalog, workbench},
};
use rscapy_pcap::collection::CaptureCollection;
use rscapy_script::{native_packet::NativePacket, packet_list::NativePacketList};
use std::io::{self, Write};
use std::path::Path;

const GRAPH_PACKET: &str = "graph-packet PROTOCOL HEX [text|svg|dot]";
const GRAPH_PCAP: &str = "graph-pcap PATH [text|svg|dot] [COUNT]";

const CHART_PCAP: &str = "chart-pcap PATH VIEW [FORMAT] [PARAMETER] [COUNT]";

fn read_capture(path: &str, count: Option<&String>) -> Result<CaptureCollection, String> {
    let path = Path::new(path);
    match count {
        Some(count) => CaptureCollection::read_prefix(
            path,
            count.parse().map_err(|_| "Expected a count from 1 to 32")?,
        ),
        None => CaptureCollection::read(path),
    }
}

fn chart(arguments: &[String]) -> Result<String, String> {
    if !(3..=6).contains(&arguments.len()) {
        return Err(format!("Usage: {CHART_PCAP}"));
    }
    let capture = read_capture(&arguments[1], arguments.get(5))?;
    let format = arguments.get(3).map_or("text", String::as_str);
    let parameter = arguments
        .get(4)
        .filter(|p| *p != "-")
        .map_or("", String::as_str);
    NativePacketList::from_capture(&capture)?.chart(&arguments[2], parameter, format)
}

fn graph(arguments: &[String]) -> Result<String, String> {
    let catalog = Catalog::current()?;
    let format = |index: usize| arguments.get(index).map_or("text", String::as_str);
    if arguments[0] == "graph-packet" {
        if !(3..=4).contains(&arguments.len()) {
            return Err(format!("Usage: {GRAPH_PACKET}"));
        }
        let bytes = workbench::parse_hex(&arguments[2])?;
        let packet = catalog.decode(&arguments[1], &bytes)?;
        return PacketGraph::layers(&packet)?.render(format(3));
    }
    if !(2..=4).contains(&arguments.len()) {
        return Err(format!("Usage: {GRAPH_PCAP}"));
    }
    let capture = read_capture(&arguments[1], arguments.get(3))?;
    let packets = capture
        .records()
        .iter()
        .enumerate()
        .map(|(index, record)| {
            catalog
                .capture_protocol(record.link_type, &record.data)
                .and_then(|root| catalog.decode(root, &record.data))
                .map_err(|e| format!("Record {index}: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    PacketGraph::conversations(&packets)?.render(format(2))
}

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

            inspect_capture(path, io::stdout().lock())
        }

        Some("graph-packet" | "graph-pcap") => {
            println!("{}", graph(arguments)?);
            Ok(())
        }
        Some("chart-pcap") => {
            println!("{}", chart(arguments)?);
            Ok(())
        }
        Some(kind @ ("pdfdump" | "psdump")) => {
            let [_, protocol, hex, output] = arguments else {
                return Err(format!("Usage: {kind} PROTOCOL HEX OUTPUT"));
            };
            NativePacket::from_bytes(protocol, workbench::parse_hex(hex)?)?
                .export_layout(kind, Path::new(output))
        }
        Some("analysis-help") => {
            println!("{GRAPH_PACKET}");
            println!("{GRAPH_PCAP}");
            println!("{CHART_PCAP}");
            println!("  VIEW: length, plot, diffplot, multiplot, histogram, bandwidth, protocols,");
            println!("        timeline, sequence, afterglow, conversations");
            println!("  FORMAT: text (default), svg, or dot (afterglow and conversations only)");
            println!("  PARAMETER: field, comma-separated fields (multiplot), bin width in bytes");
            println!("             (histogram), or interval in ms (bandwidth)");
            println!("  Use - to omit PARAMETER before COUNT (first 1 to 32 packets).");
            println!("pdfdump PROTOCOL HEX OUTPUT");
            println!("psdump PROTOCOL HEX OUTPUT");
            println!("inspect PROTOCOL HEX");
            println!("inspect-pcap PATH");
            println!("Use protocol-list to see registered protocols.");

            Ok(())
        }

        _ => Err("Unknown analysis command".into()),
    }
}

fn inspect_capture(path: &str, mut out: impl Write) -> Result<(), String> {
    let records =
        rscapy_pcap::reader::read_capture(std::path::Path::new(path), 20, 16 * 1024 * 1024)
            .map_err(|error| error.to_string())?;

    let catalog = Catalog::current()?;
    let mut render = || -> io::Result<()> {
        writeln!(out, "Capture analysis: up to 20 records")?;
        for (index, record) in records.iter().enumerate() {
            writeln!(out, "\n=== CAPTURE PACKET {} ===", index + 1)?;
            writeln!(
                out,
                "Timestamp: {}.{:06}",
                record.seconds, record.microseconds
            )?;
            writeln!(
                out,
                "Captured: {} | Original: {} | Link type: {}",
                record.captured_length, record.original_length, record.link_type
            )?;
            if let Ok(protocol) = catalog.capture_protocol(record.link_type, &record.data) {
                match workbench::inspect(protocol, &record.data) {
                    Ok(output) => writeln!(out, "{output}")?,
                    Err(error) => {
                        writeln!(out, "[WARNING] Analysis failed: {error}")?;
                        writeln!(
                            out,
                            "{}",
                            rscapy_packet::analysis::display::hexdump(&record.data, 256)
                        )?;
                    }
                }
            } else {
                writeln!(out, "[INFO] Unsupported capture link type")?;
            }
        }
        out.flush()
    };
    match render() {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(|error| format!("Cannot write capture analysis: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{graph, inspect_capture, io};

    #[test]
    fn capture_output_only_tolerates_a_closed_pipe() {
        struct FailedWriter(io::ErrorKind);
        impl io::Write for FailedWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/pcap/analysis-arp.pcap"
        );
        inspect_capture(path, FailedWriter(io::ErrorKind::BrokenPipe)).unwrap();
        let err = inspect_capture(path, FailedWriter(io::ErrorKind::PermissionDenied)).unwrap_err();
        assert!(err.contains("Cannot write capture analysis"));
    }

    #[test]
    fn graph_capture_uses_arp_addresses_and_checks_bounds() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/pcap/analysis-arp.pcap"
        );
        let mut args = vec!["graph-pcap".into(), path.into(), "text".into(), "1".into()];
        assert!(
            graph(&args)
                .unwrap()
                .contains("192.0.2.10 → 192.0.2.1  |  ARP")
        );
        args[3] = "33".into();
        assert!(graph(&args).is_err());
        args.pop();
        args[2] = "html".into();
        assert!(graph(&args).is_err());
    }
}
