//! Offline rendering adapters shared by Rhai, the graph panel and CLI.
use crate::{native_packet::NativePacket, packet_list::NativePacketList};
use rhai::{Array, Engine, EvalAltResult, INT, Map};
use rscapy_packet::{
    analysis::{charts::Chart, graph::PacketGraph, layout, relations},
    standard::unified,
};
use std::path::Path;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

impl NativePacket {
    pub fn export_layout(&self, kind: &str, path: &Path) -> Result<(), String> {
        self.layout_file(kind, path, false)
    }

    fn layout_file(&self, kind: &str, path: &Path, layers_only: bool) -> Result<(), String> {
        let (_, mut report) = unified::inspect(self.protocol(), self.bytes())?;
        if layers_only {
            for layer in &mut report.layers {
                layer.fields.clear();
            }
        }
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
        self.selected_chart(mode, parameter, format, 0, self.len(), 1)
    }

    fn selected_chart(
        &self,
        mode: &str,
        parameter: &str,
        format: &str,
        start: usize,
        count: usize,
        stride: usize,
    ) -> Result<String, String> {
        let mut packets = Vec::with_capacity(count);
        let mut lengths = Vec::with_capacity(self.len());
        let mut times = Vec::with_capacity(self.len());
        for (index, packet) in self
            .iter()
            .enumerate()
            .skip(start)
            .step_by(stride)
            .take(count)
        {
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
    finish(list.chart(mode, parameter, format)?)
}

fn finish(output: String) -> ScriptResult<String> {
    if output.len() > crate::interactive_runtime::MAX_OUTPUT {
        return Err("Chart exceeds script output limit".into());
    }
    Ok(output)
}

fn field_names(fields: Array) -> ScriptResult<String> {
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
    Ok(names.join(","))
}

fn multiple(list: &NativePacketList, fields: Array, format: &str) -> ScriptResult<String> {
    render(list, "multiplot", &field_names(fields)?, format)
}

fn configured(
    list: &NativePacketList,
    mode: &str,
    parameter: &str,
    mut options: Map,
) -> ScriptResult<String> {
    let mut number = |key: &str, default: usize| -> Result<usize, String> {
        match options.remove(key) {
            None => Ok(default),
            Some(v) => v
                .try_cast::<INT>()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n <= crate::packet_list::MAX_PACKETS)
                .ok_or_else(|| format!("Invalid chart {key}")),
        }
    };
    let start = number("start", 0)?;
    let stride = number("stride", 1)?;
    if start >= list.len() || stride == 0 {
        return Err("Invalid chart start or stride".into());
    }
    let available = (list.len() - start).div_ceil(stride);
    let count = number("count", available)?;
    if count == 0 || count > available {
        return Err("Invalid chart count".into());
    }
    let mut string = |key: &str| {
        options
            .remove(key)
            .map(|v| {
                v.into_string()
                    .map_err(|_| format!("Expected string for {key}"))
            })
            .transpose()
    };
    let format = string("format")?.unwrap_or_else(|| "text".into());
    if !options.is_empty() {
        return Err("Unknown chart option".into());
    }
    finish(list.selected_chart(mode, parameter, &format, start, count, stride)?)
}

pub(crate) fn register(engine: &mut Engine) {
    for mode in ["afterglow", "sequence", "conversations", "plot", "diffplot"] {
        engine.register_fn(mode, move |list: &mut NativePacketList, options: Map| {
            configured(list, mode, "", options)
        });
    }
    for mode in ["plot", "diffplot"] {
        engine.register_fn(
            mode,
            move |list: &mut NativePacketList, field: &str, options: Map| {
                configured(list, mode, field, options)
            },
        );
    }
    engine.register_fn(
        "multiplot",
        |list: &mut NativePacketList, fields: Array, options: Map| {
            configured(list, "multiplot", &field_names(fields)?, options)
        },
    );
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
            move |packet: &mut NativePacket, path: &str, mode: &str| -> ScriptResult<()> {
                if mode != "masked" {
                    return Err("Expected masked".into());
                }
                packet.diagram_file(format, Path::new(path), true)?;
                Ok(())
            },
        );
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
            move |packet: &mut NativePacket, path: &str, mode: &str| -> ScriptResult<()> {
                if mode != "layers" {
                    return Err("Expected layers".into());
                }
                packet.layout_file(kind, Path::new(path), true)?;
                Ok(())
            },
        );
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
        self.diagram_file(format, path, false)
    }

    fn diagram_file(&self, format: &str, path: &Path, masked: bool) -> Result<(), String> {
        let mut diagram = self.dissection();
        if masked {
            diagram.bytes.fill(0);
            diagram.warning = Some("Masked: all captured bytes replaced with zeros".into());
        }

        let bytes = match format {
            "svg" => diagram.svg()?.into_bytes(),
            "png" => diagram.png()?,
            _ => return Err("Expected svg or png".into()),
        };

        rscapy_pcap::writer::write_report(path, &bytes)
    }
}
