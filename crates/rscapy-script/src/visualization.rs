//! Offline rendering adapters shared by Rhai, the graph panel and CLI.
use crate::{native_packet::NativePacket, packet_list::NativePacketList};
use rhai::{Array, Engine, EvalAltResult, INT};
use rscapy_packet::{
    analysis::{charts::Chart, graph::PacketGraph, layout, relations},
    standard::unified,
};
use std::path::Path;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

impl NativePacket {
    pub fn export_layout(&self, kind: &str, path: &Path) -> Result<(), String> {
        let (_, report) = unified::inspect(self.protocol(), self.bytes())?;
        let bytes = match kind {
            "pdfdump" => layout::pdfdump(&report)?,
            "psdump" => layout::psdump(&report)?,
            _ => return Err("Expected pdfdump or psdump".into()),
        };
        rscapy_pcap::writer::write_report(path, &bytes)
    }
}

impl NativePacketList {
    /// A view parameter is a field, comma-separated fields, bin size or interval.
    /// An empty parameter selects the default for that view.
    pub fn chart(&self, mode: &str, parameter: &str, format: &str) -> Result<String, String> {
        let mut packets = Vec::with_capacity(self.len());
        let mut lengths = Vec::with_capacity(self.len());
        let mut times = Vec::with_capacity(self.len());
        for (index, packet) in self.iter().enumerate() {
            packets.push(
                unified::decode(packet.protocol(), packet.bytes())
                    .map_err(|e| format!("Packet {index}: {e}"))?,
            );
            lengths.push(packet.bytes().len());
            times.push(packet.metadata().time_micros);
        }
        let data = Chart::new(&packets, &lengths, &times)?;
        let field = if parameter.is_empty() {
            "length"
        } else {
            parameter
        };
        match mode {
            "length" | "plot" => data.plot(field, format),
            "diffplot" => data.diffplot(field, format),
            "multiplot" => {
                let fields = parameter
                    .split(',')
                    .take(9)
                    .map(str::trim)
                    .collect::<Vec<_>>();
                data.multiplot(&fields, format)
            }
            "histogram" => {
                let width = if parameter.is_empty() {
                    lengths.iter().copied().max().unwrap_or(0) / 12 + 1
                } else {
                    parameter
                        .parse()
                        .map_err(|_| "Expected a positive bin width in bytes")?
                };
                data.histogram(width, format)
            }
            "bandwidth" => {
                let ms = if parameter.is_empty() {
                    1000
                } else {
                    parameter
                        .parse()
                        .map_err(|_| "Expected a positive interval in ms")?
                };
                data.bandwidth(ms, format)
            }
            _ if !parameter.is_empty() => Err(format!("Unexpected parameter for {mode}")),
            "protocols" => data.protocols(format),
            "timeline" => relations::timeline(&packets, &lengths, &times, format),
            "sequence" => relations::sequence(&packets, &lengths, &times, format),
            "afterglow" => relations::afterglow(&packets, &lengths, &times, format),
            "conversations" => PacketGraph::conversations(&packets)?.render(format),
            _ => Err("Unknown chart view".into()),
        }
    }
}

fn render(
    list: &NativePacketList,
    mode: &str,
    parameter: &str,
    format: &str,
) -> ScriptResult<String> {
    let output = list.chart(mode, parameter, format)?;
    if output.len() > crate::interactive_runtime::MAX_OUTPUT {
        return Err("Chart exceeds script output limit".into());
    }
    Ok(output)
}

fn multiple(list: &NativePacketList, fields: Array, format: &str) -> ScriptResult<String> {
    if !(1..=8).contains(&fields.len()) {
        return Err("Expected 1–8 field names".into());
    }
    let names = fields
        .into_iter()
        .map(|value| {
            value
                .into_string()
                .ok()
                .filter(|s| !s.is_empty() && s.len() <= 64 && !s.contains(','))
                .ok_or("Expected a field name")
        })
        .collect::<Result<Vec<_>, _>>()?;
    render(list, "multiplot", &names.join(","), format)
}

pub(crate) fn register(engine: &mut Engine) {
    for mode in [
        "afterglow",
        "timeline",
        "sequence",
        "protocols",
        "histogram",
        "bandwidth",
    ] {
        engine.register_fn(mode, move |list: &mut NativePacketList| {
            render(list, mode, "", "text")
        });
        engine.register_fn(mode, move |list: &mut NativePacketList, format: &str| {
            render(list, mode, "", format)
        });
    }
    for mode in ["histogram", "bandwidth"] {
        engine.register_fn(mode, move |list: &mut NativePacketList, size: INT| {
            render(list, mode, &size.to_string(), "text")
        });
        engine.register_fn(
            mode,
            move |list: &mut NativePacketList, size: INT, format: &str| {
                render(list, mode, &size.to_string(), format)
            },
        );
    }
    for mode in ["plot", "diffplot"] {
        engine.register_fn(mode, move |list: &mut NativePacketList| {
            render(list, mode, "", "text")
        });
        engine.register_fn(mode, move |list: &mut NativePacketList, field: &str| {
            render(list, mode, field, "text")
        });
        engine.register_fn(
            mode,
            move |list: &mut NativePacketList, field: &str, format: &str| {
                render(list, mode, field, format)
            },
        );
    }
    engine.register_fn("multiplot", |list: &mut NativePacketList, fields: Array| {
        multiple(list, fields, "text")
    });
    engine.register_fn(
        "multiplot",
        |list: &mut NativePacketList, fields: Array, format: &str| multiple(list, fields, format),
    );
    engine.register_fn("dissection", |packet: &mut NativePacket| {
        packet.dissection().summary()
    });

    for (method, format) in [("svgdump", "svg"), ("pngdump", "png")] {
        engine.register_fn(
            method,
            move |packet: &mut NativePacket, path: &str| -> ScriptResult<()> {
                packet.export_dissection(format, Path::new(path))?;

                Ok(())
            },
        );
    }

    for kind in ["pdfdump", "psdump"] {
        engine.register_fn(
            kind,
            move |packet: &mut NativePacket, path: &str| -> ScriptResult<()> {
                packet.export_layout(kind, Path::new(path))?;
                Ok(())
            },
        );
    }
}

impl NativePacket {
    pub fn dissection(&self) -> rscapy_packet::analysis::dissection::Dissection {
        rscapy_packet::analysis::dissection::Dissection::inspect(self.protocol(), self.bytes())
    }

    pub fn export_dissection(&self, format: &str, path: &Path) -> Result<(), String> {
        let diagram = self.dissection();

        let bytes = match format {
            "svg" => diagram.svg()?.into_bytes(),
            "png" => diagram.png()?,
            _ => return Err("Expected svg or png".into()),
        };

        rscapy_pcap::writer::write_report(path, &bytes)
    }
}
