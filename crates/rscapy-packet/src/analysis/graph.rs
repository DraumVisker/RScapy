//! Bounded offline graphs built from decoded fields, never raw payload text.
use super::display::format_protocol_value;
use crate::{layer::Layer, payload::Packet};
use rscapy_fields::value::FieldValue;
use std::{collections::BTreeMap, fmt::Write};

pub(super) const DOT_THEME: &str = r##"  graph [bgcolor="#282a36",fontcolor="#bd93f9",fontname="monospace",pad=0.25];
  node [style="rounded,filled",color="#6272a4",fillcolor="#383b50",fontcolor="#8be9fd",fontname="monospace"];
  edge [color="#50fa7b",fontcolor="#f8f8f2",fontname="monospace"];"##;

const MAX_PACKETS: usize = 32;
const MAX_HEADERS: usize = 128;

#[derive(Debug, Clone)]
struct Edge {
    from: usize,
    to: usize,
    label: String,
}

/// A read-only view of layer containment or observed directional conversations.
/// Labels come only from validated protocol IDs, fixed-size addresses and integers.
#[derive(Debug, Clone)]
pub struct PacketGraph {
    title: String,
    nodes: Vec<String>,
    edges: Vec<Edge>,
    layers: bool,
}

impl PacketGraph {
    pub fn layers(packet: &Packet) -> Result<Self, String> {
        if packet.layers.len() > MAX_HEADERS {
            return Err("Layer graph exceeds 128 headers".into());
        }
        let mut nodes = Vec::new();
        let mut end = 0;
        for (index, layer) in packet.layers.iter().enumerate() {
            end = layer
                .offset
                .checked_add(layer.length)
                .ok_or("Layer offset overflow")?;
            nodes.push(format!(
                "#{index}  {}  |  offset {}  |  {} B",
                layer.protocol, layer.offset, layer.length
            ));
        }
        if !packet.payload.is_empty() {
            nodes.push(format!(
                "#{}  Raw  |  offset {end}  |  {} B",
                nodes.len(),
                packet.payload.len()
            ));
        }
        let edges = (1..nodes.len())
            .map(|to| Edge {
                from: to - 1,
                to,
                label: String::new(),
            })
            .collect();
        Ok(Self {
            title: format!("Packet layers / {} headers", packet.layers.len()),
            nodes,
            edges,
            layers: true,
        })
    }

    /// Group equal directed endpoint/transport tuples and retain zero-based packet indices.
    pub fn conversations(packets: &[Packet]) -> Result<Self, String> {
        if packets.len() > MAX_PACKETS {
            return Err("Conversation graph exceeds 32 packets".into());
        }
        let mut nodes = Vec::new();
        let mut node = |address: String| {
            if let Some(i) = nodes.iter().position(|v| v == &address) {
                return i;
            }
            nodes.push(address);
            nodes.len() - 1
        };
        let mut groups = BTreeMap::<_, Vec<usize>>::new();
        let mut skipped = 0;
        for (index, packet) in packets.iter().enumerate() {
            if packet.layers.len() > MAX_HEADERS {
                return Err(format!("Packet {index} exceeds 128 headers"));
            }
            let Some((source, destination, kind)) = endpoints(packet) else {
                skipped += 1;
                continue;
            };
            groups
                .entry((node(source), node(destination), kind))
                .or_default()
                .push(index);
        }
        let mut edges = groups
            .into_iter()
            .map(|((from, to, kind), indices)| {
                let ids = indices
                    .iter()
                    .map(|id| format!("#{id}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    indices[0],
                    Edge {
                        from,
                        to,
                        label: format!("{kind}  |  count {}  |  {ids}", indices.len()),
                    },
                )
            })
            .collect::<Vec<_>>();
        edges.sort_by_key(|(first, _)| *first);
        Ok(Self {
            title: format!(
                "Conversations / {} packets / {skipped} skipped",
                packets.len()
            ),
            nodes,
            edges: edges.into_iter().map(|(_, edge)| edge).collect(),
            layers: false,
        })
    }

    pub fn render(&self, format: &str) -> Result<String, String> {
        match format {
            "text" => Ok(self.text()),
            "dot" => Ok(self.dot()),
            "svg" => Ok(self.svg()),
            _ => Err("Expected graph format: text, dot or svg".into()),
        }
    }

    pub fn text(&self) -> String {
        let mut out = self.title.clone();
        if self.layers {
            for (i, label) in self.nodes.iter().enumerate() {
                if i != 0 {
                    out.push_str("\n  ↓");
                }
                write!(out, "\n{label}").unwrap();
            }
        } else {
            for edge in &self.edges {
                write!(
                    out,
                    "\n{} → {}  |  {}",
                    self.nodes[edge.from], self.nodes[edge.to], edge.label
                )
                .unwrap();
            }
        }
        out
    }

    pub fn dot(&self) -> String {
        let direction = if self.layers { "TB" } else { "LR" };
        let mut out = format!(
            "digraph RScapy {{\n  rankdir={direction};\n  label=\"{}\";\n  node [shape=box];\n{DOT_THEME}\n",
            self.title
        );
        for (i, label) in self.nodes.iter().enumerate() {
            writeln!(out, "  n{i} [label=\"{label}\"];").unwrap();
        }
        for edge in &self.edges {
            writeln!(
                out,
                "  n{} -> n{} [label=\"{}\"];",
                edge.from, edge.to, edge.label
            )
            .unwrap();
        }
        out.push('}');
        out
    }

    /// Standalone SVG: a header stack or one lane per observed endpoint.
    pub fn svg(&self) -> String {
        let lane = self.nodes.iter().map(String::len).max().unwrap_or(0) * 9 + 56;
        let lane = lane.max(200);
        let rows = if self.layers {
            self.nodes.len()
        } else {
            self.edges.len()
        };
        let width = if self.layers {
            lane.max(480)
        } else {
            let longest = self
                .edges
                .iter()
                .map(|edge| edge.label.len())
                .max()
                .unwrap_or(0);
            (lane * self.nodes.len()).max(520).max(longest * 9 + 40)
        };
        let height = if self.layers {
            80 + rows * 76
        } else {
            142 + rows * 72
        };
        let mut out = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img">
<title>{}</title>
<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10Z" fill="#50fa7b"/></marker></defs>
<rect width="100%" height="100%" fill="#20222e"/>
<g font-family="DejaVu Sans Mono, Liberation Mono, Courier New, monospace" font-size="14" fill="#f8f8f2" text-anchor="middle">
<text x="50%" y="32" font-size="17" fill="#bd93f9">{}</text>
"##,
            self.title, self.title
        );
        let center = |i: usize| (2 * i + 1) * width / (2 * self.nodes.len());
        for (i, label) in self.nodes.iter().enumerate() {
            let (x, y, w) = if self.layers {
                (width / 2, 56 + i * 76, width - 40)
            } else {
                (center(i), 56, lane - 20)
            };
            if !self.layers {
                writeln!(
                    out,
                    r##"<path d="M{x} 96V{}" stroke="#6272a4" stroke-dasharray="5 5"/>"##,
                    height - 14
                )
                .unwrap();
            }
            writeln!(out, r##"<rect x="{}" y="{y}" width="{w}" height="40" rx="8" fill="#383b50"/><text x="{x}" y="{}" fill="#8be9fd">{label}</text>"##, x-w/2, y+25).unwrap();
        }
        for (i, edge) in self.edges.iter().enumerate() {
            let path = if self.layers {
                format!("M{} {}v32", width / 2, 98 + i * 76)
            } else {
                let (x, dest, y) = (center(edge.from), center(edge.to), 152 + i * 72);
                let half = (edge.label.len() * 9).div_ceil(2) + 8;
                let label_x = ((x + dest) / 2).clamp(half, width - half);
                writeln!(
                    out,
                    r##"<rect x="{}" y="{}" width="{}" height="20" fill="#20222e"/><text x="{label_x}" y="{}">{}</text>"##,
                    label_x - half, y - 27, half * 2, y - 12, edge.label
                )
                .unwrap();
                if x == dest {
                    format!("M{x} {y}h42v16h-42")
                } else {
                    format!("M{x} {y}H{dest}")
                }
            };
            writeln!(out, r##"<path d="{path}" fill="none" stroke="#50fa7b" stroke-width="2" marker-end="url(#arrow)"/>"##).unwrap();
        }
        out.push_str("</g></svg>");
        out
    }
}

fn pair(layer: &Layer, kind: &str, a: &str, b: &str, len: usize) -> Option<(String, String)> {
    let address = |name| {
        let value = layer.getfieldval(name)?;
        if !matches!(value, FieldValue::Bytes(bytes) if bytes.len() == len) {
            return None;
        }
        let field = match name {
            "spa" | "sha" => "src",
            "tpa" | "tha" => "dst",
            _ => name,
        };
        Some(format_protocol_value(kind, field, value))
    };
    Some((address(a)?, address(b)?))
}

pub(super) fn endpoints(packet: &Packet) -> Option<(String, String, String)> {
    let mut fallback = None;
    for (index, layer) in packet.layers.iter().enumerate() {
        let id = layer.protocol.as_str();
        match id {
            "ipv4" | "ipv6" => {
                let (src, dst) = pair(layer, id, "src", "dst", if id == "ipv4" { 4 } else { 16 })?;
                let mut kind = id.to_uppercase();
                for inner in &packet.layers[index + 1..] {
                    match inner.protocol.as_str() {
                        "udp" | "tcp" => {
                            kind = inner.protocol.as_str().to_uppercase();
                            if let (Some(FieldValue::Unsigned(a)), Some(FieldValue::Unsigned(b))) =
                                (inner.getfieldval("sport"), inner.getfieldval("dport"))
                            {
                                write!(kind, " {a} to {b}").unwrap();
                            }
                            break;
                        }
                        "icmp" | "icmpv6" => {
                            kind = inner.protocol.as_str().to_uppercase();
                            break;
                        }
                        "ipv4" | "ipv6" => break,
                        _ => (),
                    }
                }
                return Some((src, dst, kind));
            }
            // RFC 903 leaves both protocol addresses undefined in reverse requests.
            "rarp" if layer.getfieldval("htype") == Some(&FieldValue::Unsigned(1)) => {
                if let Some((a, b)) = pair(layer, "ethernet", "sha", "tha", 6) {
                    return Some((a, b, "RARP".into()));
                }
            }
            "arp" if layer.getfieldval("ptype") == Some(&FieldValue::Unsigned(0x800)) => {
                if let Some((a, b)) = pair(layer, "ipv4", "spa", "tpa", 4) {
                    return Some((a, b, "ARP".into()));
                }
            }
            "ethernet" => {
                fallback = pair(layer, id, "src", "dst", 6).map(|(a, b)| (a, b, "Ethernet".into()))
            }
            "dot11" if matches!(layer.getfieldval("type"), Some(FieldValue::Unsigned(0 | 2))) => {
                fallback = pair(layer, id, "addr2", "addr1", 6)
                    .map(|(a, b)| (a, b, "802.11 TX to RX".into()));
            }
            _ => (),
        }
    }
    fallback
}
