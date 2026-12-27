//! Plain-text Scapy 2.8.0 views of decoded packets. Never assemble the packet,
//! resolve names over the network, or substitute defaults for missing fields.

use super::display::format_protocol_value;
use crate::{byte_engine::MAX_PACKET_BYTES, layer::Layer, payload::Packet, standard::options};
use rscapy_fields::value::FieldValue;
use std::fmt::{Display, Write};

const MAX_DISPLAY: usize = 65_536;

/// Scapy 2.8 `hexdump(dump=True)` in the plain, uncolored theme.
/// Unlike the native preview, this returns a complete report or an error.
pub fn hexdump(data: &[u8]) -> Result<String, String> {
    if data.len() > MAX_PACKET_BYTES {
        return Err("Hex dump exceeds packet limit".into());
    }
    let rows = data.len().div_ceil(16);
    // Four offset digits, two spaces, 16 hex slots, one separator and a newline.
    let size = (rows * 56 + data.len()).saturating_sub(1);
    if size > 262_144 {
        return Err("Hex dump exceeds output limit".into());
    }
    let mut out = String::with_capacity(size);
    for (row, chunk) in data.chunks(16).enumerate() {
        if row != 0 {
            out.push('\n');
        }
        let _ = write!(out, "{:04x}  ", row * 16);
        for byte in chunk {
            let _ = write!(out, "{byte:02X} ");
        }
        out.extend(std::iter::repeat_n(' ', 3 * (16 - chunk.len()) + 1));
        out.extend(chunk.iter().map(|&byte| match byte {
            32..=126 => char::from(byte),
            _ => '.',
        }));
    }
    Ok(out)
}

/// Return class names only for unambiguous standard layer mappings.
pub fn layer_names(packet: &Packet) -> Result<Vec<&'static str>, String> {
    let mut names = Vec::new();
    for (depth, layer) in packet.layers.iter().enumerate() {
        let name = layer.protocol.as_str();
        names.push(match name {
            "ethernet" => "Ether",
            "vlan" => vlan_class(packet, depth)?,
            "arp" => "ARP",
            "ipv4" => "IP",
            "ipv6" => "IPv6",
            "ipv6_hop" => "IPv6ExtHdrHopByHop",
            "ipv6_routing" => "IPv6ExtHdrRouting",
            "ipv6_fragment" => "IPv6ExtHdrFragment",
            "ipv6_destination" => "IPv6ExtHdrDestOpt",
            "tcp" => "TCP",
            "udp" => "UDP",
            "icmp" => "ICMP",
            "dns" => "DNS",
            "bootp" => "BOOTP",
            "dhcp" => "DHCP",
            "radiotap" => "RadioTap",
            "dot11" => "Dot11",
            "dot11qos" => "Dot11QoS",
            "dot11beacon" => "Dot11Beacon",
            "dot11proberesp" => "Dot11ProbeResp",
            "raw" => "Raw",
            _ => return Err(format!("No unambiguous Scapy class for {name}")),
        });
    }
    let (class, data) = tail(packet)?;
    if !data.is_empty() {
        names.push(class);
    }
    Ok(names)
}

// Both tag types use the same Rust codec. The enclosing TPID distinguishes them.
fn vlan_class(packet: &Packet, depth: usize) -> Result<&'static str, String> {
    match packet.layers[..depth].last() {
        None => Ok("Dot1Q"),
        Some(parent) => match number(parent, "ethertype")? {
            0x8100 => Ok("Dot1Q"),
            0x88a8 => Ok("Dot1AD"),
            _ => Err("Unsupported VLAN tag protocol".into()),
        },
    }
}

fn tail(packet: &Packet) -> Result<(&'static str, &[u8]), String> {
    let data = packet.payload.as_slice();
    if let Some(last) = packet.layers.last() {
        match last.protocol.as_str() {
            "arp" => return Ok(("Padding", data)),
            "vlan" if number(last, "ethertype")? == 0 => return Ok(("Padding", data)),
            // The native ICMP codec consumes only type, code and checksum.
            "icmp" if matches!(number(last, "type")?, 0 | 8) => {
                return Ok(("Raw", data.get(4..).ok_or("Truncated ICMP echo header")?));
            }
            _ => {}
        }
    }
    Ok(("Raw", data))
}

/// One-line summary. Pass the original capture size, including any bytes the
/// decoder excluded at the IP boundary, so padding cannot silently disappear.
pub fn summary(packet: &Packet, captured_len: usize) -> Result<String, String> {
    render(packet, captured_len, View::Summary)
}

/// Equivalent to `show(dump=True)` with `NoTheme` for the supported subset.
/// Returns an error rather than emitting a partial or truncated dump.
pub fn show(packet: &Packet, captured_len: usize) -> Result<String, String> {
    render(packet, captured_len, View::Dump)
}

#[derive(Clone, Copy)]
enum View {
    Summary,
    Dump,
}

fn render(packet: &Packet, captured_len: usize, view: View) -> Result<String, String> {
    let mut layers = packet.layers.iter().peekable();
    let start = usize::from(
        layers
            .next_if(|l| l.protocol.as_str() == "ethernet")
            .is_some(),
    );
    let mut depth = start;
    while layers.next_if(|l| l.protocol.as_str() == "vlan").is_some() {
        if depth - start == 32 {
            return Err("VLAN traversal limit exceeded".into());
        }
        depth += 1;
    }
    let arp = layers.next_if(|l| l.protocol.as_str() == "arp");
    if arp.is_some() && layers.peek().is_some() {
        return Err("Unsupported Scapy layer after ARP".into());
    }
    let ip = layers.next_if(|l| matches!(l.protocol.as_str(), "ipv4" | "ipv6"));
    let transport = layers.next_if(|l| matches!(l.protocol.as_str(), "tcp" | "udp" | "icmp"));
    if let Some(other) = layers.next() {
        return Err(format!("Unsupported Scapy layer: {}", other.protocol));
    }
    if captured_len == 0 || captured_len > MAX_PACKET_BYTES {
        return Err("Invalid Scapy packet size".into());
    }
    let mut end = 0;
    for layer in &packet.layers {
        if layer.offset != end {
            return Err("Non-contiguous Scapy headers".into());
        }
        end = end
            .checked_add(layer.length)
            .ok_or("Header size overflow")?;
    }
    if captured_len.checked_sub(end) != Some(packet.payload.len()) {
        return Err("Scapy views do not support padding or incomplete headers".into());
    }

    let mut text = String::new();
    let (class, raw) = tail(packet)?;
    for index in 0..depth {
        view.link(&mut text, packet, index)?;
    }
    if let Some(arp) = arp {
        view.arp(&mut text, arp, depth)?;
    }
    let mut endpoints = None;
    if let Some(ip) = ip {
        endpoints = view.network(&mut text, ip, transport, captured_len - ip.offset, depth)?;
    }
    if let Some(layer) = transport {
        let depth = packet.layers.len() - 1;
        if layer.protocol.as_str() == "icmp" {
            view.echo(&mut text, layer, endpoints, &packet.payload, depth)?;
        } else {
            view.transport(&mut text, layer, endpoints, raw.len(), depth)?;
        }
    }
    if !raw.is_empty() {
        match view {
            View::Summary if text.is_empty() => text.push_str(class),
            View::Summary => write!(text, " / {class}").unwrap(),
            View::Dump => {
                let dump = Dump::header(&mut text, packet.layers.len(), class);
                write!(dump.text, "{}load      = ", dump.indent).unwrap();
                raw_repr(dump.text, raw)?;
            }
        }
    }
    Ok(text)
}

impl View {
    fn link(self, text: &mut String, packet: &Packet, depth: usize) -> Result<(), String> {
        let layer = &packet.layers[depth];
        let vlan = layer.protocol.as_str() == "vlan";
        if layer.length != (if vlan { 4 } else { 14 }) {
            return Err("Invalid Ethernet or VLAN header length".into());
        }
        let child = packet.layers.get(depth + 1);
        let empty_tail = packet.payload.is_empty();
        let kind = number(layer, "ethertype")?;
        let label = match (kind, child.map(|l| l.protocol.as_str())) {
            (0x8100, Some("vlan")) => "n_802_1Q".into(),
            (0x88a8, Some("vlan")) => "802_1AD".into(),
            (0x0806, Some("arp")) => "ARP".into(),
            (0, None) if vlan => "0x0".into(),
            (0x0800, Some("ipv4")) | (0x0800, None) if child.is_some() || empty_tail => {
                "IPv4".into()
            }
            (0x86dd, Some("ipv6")) | (0x86dd, None) if child.is_some() || empty_tail => {
                "IPv6".into()
            }
            (0x9000, None) => "LOOP".into(),
            (0x1234 | 0x88b5 | 0x88b6 | 0xabcd | 0xbeef | 0xdead | 0xffff, None) => {
                format!("{kind:#x}")
            }
            _ => return Err("Unsupported Scapy EtherType or child layer".into()),
        };
        if vlan {
            let class = vlan_class(packet, depth)?;
            let prio = number(layer, "pcp")?;
            let dei = number(layer, "dei")?;
            let vid = number(layer, "vid")?;
            if prio > 7 || dei > 1 || vid > 4095 {
                return Err("Invalid VLAN tag fields".into());
            }
            match self {
                View::Summary if child.is_some() => write!(text, "{class} / ").unwrap(),
                View::Summary if class == "Dot1AD" => {
                    return Err("Unsupported terminal Dot1AD summary".into());
                }
                View::Summary => {
                    text.push_str("802.1q ");
                    if let Some(parent) = packet.layers[..depth]
                        .last()
                        .filter(|l| l.protocol.as_str() == "ethernet")
                    {
                        let (src, dst) = addresses(parent, 6)?;
                        write!(text, "{src} > {dst} ").unwrap();
                    }
                    write!(text, "({label}) vlan {vid}").unwrap();
                }
                View::Dump => {
                    let mut dump = Dump::header(
                        text,
                        depth,
                        if class == "Dot1AD" {
                            "802_1AD"
                        } else {
                            "802.1Q"
                        },
                    );
                    dump.field("prio", prio);
                    dump.field("dei", dei);
                    dump.field("vlan", vid);
                    dump.field("type", label);
                }
            }
            return Ok(());
        }
        let (src, dst) = addresses(layer, 6)?;
        match self {
            View::Summary if child.is_some() => text.push_str("Ether / "),
            View::Summary => write!(text, "{src} > {dst} ({label})").unwrap(),
            View::Dump => {
                let mut dump = Dump::header(text, 0, "Ethernet");
                dump.field("dst", dst);
                dump.field("src", src);
                dump.field("type", label);
            }
        }
        Ok(())
    }

    fn arp(self, text: &mut String, layer: &Layer, depth: usize) -> Result<(), String> {
        let n = |name| number(layer, name);
        let op = n("operation")?;
        if layer.length != 28
            || (n("htype")?, n("ptype")?, n("hlen")?, n("plen")?) != (1, 0x0800, 6, 4)
            || !matches!(op, 1 | 2)
        {
            return Err("Expected Ethernet/IPv4 ARP request or reply".into());
        }
        let (sha, tha) = addresses(layer, 6)?;
        let (spa, tpa) = addresses(layer, 4)?;
        match self {
            View::Summary if op == 1 => write!(text, "ARP who has {tpa} says {spa}").unwrap(),
            View::Summary => write!(text, "ARP is at {sha} says {spa}").unwrap(),
            View::Dump => {
                let mut dump = Dump::header(text, depth, "ARP");
                dump.field("hwtype", "Ethernet (10Mb)");
                dump.field("ptype", "IPv4");
                dump.field("hwlen", n("hlen")?);
                dump.field("plen", n("plen")?);
                dump.field("op", if op == 1 { "who-has" } else { "is-at" });
                dump.field("hwsrc", sha);
                dump.field("psrc", spa);
                dump.field("hwdst", tha);
                dump.field("pdst", tpa);
            }
        }
        Ok(())
    }

    fn network(
        self,
        text: &mut String,
        ip: &Layer,
        transport: Option<&Layer>,
        remaining: usize,
        depth: usize,
    ) -> Result<Option<(String, String)>, String> {
        let v4 = ip.protocol.as_str() == "ipv4";
        let n = |name| number(ip, name);
        let (name, protocol, fragment) = if v4 {
            if ip.length != 20 || n("ihl")? != 5 {
                return Err("Scapy views do not support IPv4 options".into());
            }
            if n("version")? != 4 || n("length")? != remaining as u32 {
                return Err("Invalid or truncated IPv4 packet".into());
            }
            ("IP", n("protocol")?, n("fragment")?)
        } else {
            if ip.length != 40
                || n("version")? != 6
                || n("payload_length")? != (remaining - 40) as u32
            {
                return Err("Invalid or truncated IPv6 packet".into());
            }
            ("IPv6", n("next_header")?, 0)
        };
        let label = protocol_name(v4, protocol)?;
        let valid_child = match transport.map(|l| l.protocol.as_str()) {
            Some("icmp") => v4 && protocol == 1 && fragment == 0 && n("flags")? & 1 == 0,
            Some("tcp") => protocol == 6 && fragment == 0,
            Some("udp") => protocol == 17 && fragment == 0,
            None => {
                remaining == ip.length
                    || fragment != 0
                    || matches!(protocol, 59 | 99 | 148..=255)
                    || (v4 && protocol == 0)
            }
            _ => false,
        };
        if !valid_child {
            return Err("Unsupported Scapy IP payload or first fragment".into());
        }
        let (src, dst) = addresses(ip, if v4 { 4 } else { 16 })?;
        match self {
            View::Summary if transport.is_some() => {
                write!(text, "{name} / ").unwrap();
                return Ok(Some((src, dst)));
            }
            View::Summary if v4 => {
                write!(text, "{src} > {dst} {label}").unwrap();
                if fragment != 0 {
                    write!(text, " frag:{fragment}").unwrap();
                }
            }
            View::Summary => write!(text, "{src} > {dst} ({protocol})").unwrap(),
            View::Dump => {
                let mut dump = Dump::header(text, depth, name);
                dump.field("version", n("version")?);
                if v4 {
                    dump.field("ihl", n("ihl")?);
                    dump.field("tos", format_args!("{:#x}", n("dscp")? << 2 | n("ecn")?));
                    dump.field("len", n("length")?);
                    dump.field("id", n("id")?);
                    dump.field("flags", flags(n("flags")?, &["MF", "DF", "evil"], "+"));
                    dump.field("frag", fragment);
                    dump.field("ttl", n("ttl")?);
                    dump.field("proto", label);
                    dump.field("chksum", format_args!("{:#x}", n("checksum")?));
                } else {
                    dump.field("tc", n("traffic_class")?);
                    dump.field("fl", n("flow_label")?);
                    dump.field("plen", n("payload_length")?);
                    dump.field("nh", label);
                    dump.field("hlim", n("hop_limit")?);
                }
                dump.field("src", src);
                dump.field("dst", dst);
                if v4 {
                    writeln!(dump.text, "{}\\options   \\", dump.indent).unwrap();
                }
            }
        }
        Ok(None)
    }

    fn echo(
        self,
        text: &mut String,
        layer: &Layer,
        endpoints: Option<(String, String)>,
        data: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        let kind = match (layer.length, number(layer, "type")?, number(layer, "code")?) {
            (4, 8, 0) => "echo-request",
            (4, 0, 0) => "echo-reply",
            _ => return Err("Expected ICMPv4 echo request or reply with code zero".into()),
        };
        let checksum = number(layer, "checksum")?;
        match self {
            View::Summary => {
                text.push_str("ICMP ");
                if let Some((src, dst)) = endpoints {
                    write!(text, "{src} > {dst} ").unwrap();
                }
                write!(text, "{kind} 0").unwrap();
            }
            View::Dump => {
                let &[a, b, c, d] = data.first_chunk().ok_or("Truncated ICMP echo header")?;
                let mut dump = Dump::header(text, depth, "ICMP");
                dump.field("type", kind);
                dump.field("code", 0);
                dump.field("chksum", format_args!("{checksum:#x}"));
                dump.field("id", format_args!("{:#x}", u16::from_be_bytes([a, b])));
                dump.field("seq", format_args!("{:#x}", u16::from_be_bytes([c, d])));
                dump.field("unused", "b''");
            }
        }
        Ok(())
    }

    fn transport(
        self,
        text: &mut String,
        layer: &Layer,
        endpoints: Option<(String, String)>,
        payload_len: usize,
        depth: usize,
    ) -> Result<(), String> {
        let tcp = layer.protocol.as_str() == "tcp";
        let name = if tcp { "TCP" } else { "UDP" };
        let n = |name| number(layer, name);
        let sport = n("sport")?;
        let dport = n("dport")?;
        if payload_len > 0 && ambiguous_payload(tcp, sport, dport, payload_len) {
            return Err("Unsupported Scapy application payload".into());
        }
        let src = service(tcp, sport)?;
        let dst = service(tcp, dport)?;
        let tcp_fields = if tcp {
            let words = n("data_offset")?;
            if !(5..=15).contains(&words) || words * 4 != layer.length as u32 {
                return Err("Invalid TCP header length".into());
            }
            // The codec keeps NS in the low bit of its four-bit reserved field.
            let reserved = n("reserved")?;
            let bits = n("flags")? | ((reserved & 1) << 8);
            let control = flags(bits, &["F", "S", "R", "P", "A", "U", "E", "C", "N"], "");
            Some((words, reserved >> 1, control, tcp_options(layer)?))
        } else {
            if layer.length != 8 || n("length")? != (8 + payload_len) as u32 {
                return Err("Invalid UDP length or unsupported padding".into());
            }
            None
        };
        match self {
            View::Summary => {
                if let Some((from, to)) = endpoints {
                    write!(text, "{name} {from}:{src} > {to}:{dst}").unwrap();
                } else {
                    write!(text, "{name} {src} > {dst}").unwrap();
                }
                if let Some((_, _, control, _)) = tcp_fields {
                    write!(text, " {control}").unwrap();
                }
            }
            View::Dump => {
                let mut dump = Dump::header(text, depth, name);
                dump.field("sport", src);
                dump.field("dport", dst);
                if let Some((words, reserved, control, options)) = tcp_fields {
                    dump.field("seq", n("seq")?);
                    dump.field("ack", n("ack")?);
                    dump.field("dataofs", words);
                    dump.field("reserved", reserved);
                    dump.field("flags", control);
                    dump.field("window", n("window")?);
                    dump.field("chksum", format_args!("{:#x}", n("checksum")?));
                    dump.field("urgptr", n("urgent")?);
                    dump.field("options", options);
                } else {
                    dump.field("len", n("length")?);
                    dump.field("chksum", format_args!("{:#x}", n("checksum")?));
                }
            }
        }
        Ok(())
    }
}

struct Dump<'a> {
    text: &'a mut String,
    indent: String,
}

impl<'a> Dump<'a> {
    fn header(text: &'a mut String, depth: usize, name: &str) -> Self {
        writeln!(text, "###[ {name} ]###").unwrap();
        Self {
            text,
            indent: " ".repeat(2 + 3 * depth),
        }
    }

    fn field(&mut self, name: &str, value: impl Display) {
        writeln!(self.text, "{}{name:<10}= {value}", self.indent).unwrap();
    }
}

fn number(layer: &Layer, name: &str) -> Result<u32, String> {
    if let Some(FieldValue::Unsigned(value)) = layer.fields.get(name)
        && let Ok(value) = u32::try_from(*value)
    {
        return Ok(value);
    }
    Err(format!("Missing or invalid {}.{name}", layer.protocol))
}

fn addresses(layer: &Layer, width: usize) -> Result<(String, String), String> {
    let (family, src, dst) = match (layer.protocol.as_str(), width) {
        ("arp", 6) => ("ethernet", "sha", "tha"),
        ("arp", 4) => ("ipv4", "spa", "tpa"),
        (protocol, _) => (protocol, "src", "dst"),
    };
    let address = |name: &str, role: &str| {
        let Some(value @ FieldValue::Bytes(bytes)) = layer.fields.get(name) else {
            return Err(format!("Missing {}.{name}", layer.protocol));
        };
        if bytes.len() != width {
            return Err(format!("Invalid {}.{name} width", layer.protocol));
        }
        // inet_ntop also uses dotted decimal for IPv4-compatible addresses.
        if width == 16 && bytes[..12] == [0; 12] && bytes[12..14] != [0; 2] {
            return Ok(format!(
                "::{}.{}.{}.{}",
                bytes[12], bytes[13], bytes[14], bytes[15]
            ));
        }
        Ok(format_protocol_value(family, role, value))
    };
    Ok((address(src, "src")?, address(dst, "dst")?))
}

fn flags(value: u32, names: &[&str], separator: &str) -> String {
    names
        .iter()
        .enumerate()
        .filter_map(|(bit, name)| (value & (1 << bit) != 0).then_some(*name))
        .collect::<Vec<_>>()
        .join(separator)
}

fn protocol_name(v4: bool, number: u32) -> Result<String, String> {
    Ok(match (v4, number) {
        (true, 0) => "hopopt",
        (true, 1) => "icmp",
        (true, 6) => "tcp",
        (true, 17) => "udp",
        (true, 59) => "ipv6_nonxt",
        (true, 255) => "reserved",
        (false, 6) => "TCP",
        (false, 17) => "UDP",
        (false, 58) => "ICMPv6",
        (false, 59) => "No Next Header",
        (_, 99 | 148..=255) => return Ok(number.to_string()),
        _ => return Err(format!("Unsupported Scapy IP protocol {number}")),
    }
    .into())
}

fn tcp_options(layer: &Layer) -> Result<String, String> {
    if layer.length == 20 {
        return Ok("[]".into());
    }
    let Some(FieldValue::Bytes(header)) = layer.fields.get("_header") else {
        return Err("Missing decoded TCP options".into());
    };
    if header.len() != layer.length {
        return Err("Invalid TCP option boundary".into());
    }
    let mut text = String::from("[");
    for opt in options::parse(&header[20..])? {
        if opt.offset != 0 {
            text.push_str(", ");
        }
        match (opt.kind, opt.data.as_slice()) {
            (0, []) => text.push_str("('EOL', None)"),
            (1, []) => text.push_str("('NOP', None)"),
            (2, [hi, lo]) => write!(text, "('MSS', {})", u16::from_be_bytes([*hi, *lo])).unwrap(),
            (3, [scale]) => write!(text, "('WScale', {scale})").unwrap(),
            (4, []) => text.push_str("('SAckOK', b'')"),
            (5, data) if !data.is_empty() && data.len().is_multiple_of(8) => {
                text.push_str("('SAck', (");
                for (i, word) in data.as_chunks::<4>().0.iter().enumerate() {
                    if i != 0 {
                        text.push_str(", ");
                    }
                    write!(text, "{}", u32::from_be_bytes(*word)).unwrap();
                }
                text.push_str("))");
            }
            (8, [a, b, c, d, e, f, g, h]) => write!(
                text,
                "('Timestamp', ({}, {}))",
                u32::from_be_bytes([*a, *b, *c, *d]),
                u32::from_be_bytes([*e, *f, *g, *h])
            )
            .unwrap(),
            _ => {
                return Err(format!(
                    "Unsupported or malformed Scapy TCP option {}",
                    opt.kind
                ));
            }
        }
    }
    text.push(']');
    Ok(text)
}

fn raw_repr(text: &mut String, data: &[u8]) -> Result<(), String> {
    let quote = if data.contains(&b'\'') && !data.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    text.push('b');
    text.push(char::from(quote));
    for &byte in data {
        match byte {
            b'\n' => text.push_str("\\n"),
            b'\r' => text.push_str("\\r"),
            b'\t' => text.push_str("\\t"),
            b if b == quote || b == b'\\' => {
                text.push('\\');
                text.push(char::from(b));
            }
            32..=126 => text.push(char::from(byte)),
            _ => write!(text, "\\x{byte:02x}").unwrap(),
        }
        if text.len() > MAX_DISPLAY - 2 {
            return Err("Scapy dump exceeds display limit".into());
        }
    }
    text.push(char::from(quote));
    text.push('\n');
    Ok(())
}

// A Rust Raw tail is not necessarily Raw in the reference dissector. Decline
// application bindings unless the payload is too short to match their header.
fn ambiguous_payload(tcp: bool, src: u32, dst: u32, len: usize) -> bool {
    let bound = |port| match (tcp, port) {
        (true, 53) => len >= 14,
        (true, 139 | 445) => len >= 4,
        (true, 2000) => len >= 12,
        (false, 53 | 137 | 5353) => len >= 12,
        (false, 123) => len >= 8, // NTP private mode has a shorter header than normal NTP.
        (false, 138 | 161 | 162 | 500 | 520 | 4789 | 5355) | (_, 88 | 389) => true,
        _ => false,
    };
    bound(src)
        || bound(dst)
        || (!tcp
            && (matches!(dst, 69 | 546 | 547)
                || (matches!(src, 67 | 68) && matches!(dst, 67 | 68))))
}

// Pinned to the installed 2.8.0 oracle, not the host's mutable services file.
// A missing entry is not evidence that Scapy prints the port numerically.
fn service(tcp: bool, port: u32) -> Result<String, String> {
    let name = match port {
        1 => "tcpmux",
        7 => "echo",
        9 => "discard",
        13 => "daytime",
        19 => "chargen",
        20 => "ftp_data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        42 => "nameserver",
        53 => "domain",
        67 => "bootps",
        68 => "bootpc",
        69 => "tftp",
        80 => "www_http",
        88 => "kerberos",
        110 => "pop3",
        111 => "sunrpc",
        123 => "ntp",
        137 => "netbios_ns",
        138 => "netbios_dgm",
        139 => "netbios_ssn",
        143 if tcp => "imap",
        161 => "snmp",
        162 => "snmptrap",
        179 => "bgp",
        389 => "ldap",
        443 => "https",
        445 => "microsoft_ds",
        500 => "isakmp",
        514 if tcp => "shell",
        514 => "syslog",
        520 if tcp => "efs",
        520 => "router",
        546 => "dhcpv6_client",
        547 => "dhcpv6_server",
        587 => "submission",
        631 if tcp => "ipps",
        631 => "ipp",
        853 => "domain_s",
        993 if tcp => "imaps",
        995 => "pop3s",
        1000 => "cadlock2",
        1001 if tcp => "webpush",
        1025 => "blackjack",
        1111 => "lmsocialserver",
        1234 => "search_agent",
        1337 => "menandmice_dns",
        1900 => "ssdp",
        2000 => "cisco_sccp",
        2001 if tcp => "dc",
        2001 => "wizard",
        2222 => "EtherNet_IP_1",
        2345 => "dbm",
        3000 => "remoteware_cl",
        3306 => "mysql",
        3333 => "dec_notes",
        3389 => "ms_wbt_server",
        3456 => "vat",
        4000 => "terabase",
        4321 => "rwhois",
        4444 => "nv_video",
        4567 => "tram",
        4789 if !tcp => "vxlan",
        5000 => "commplex_main",
        5001 => "commplex_link",
        5060 => "sip",
        5353 => "mdns",
        5355 => "llmnr",
        5432 => "postgresql",
        5555 => "personal_agent",
        5678 => "rrac",
        6000 => "x11",
        7777 => "cbt",
        8000 => "irdmi",
        8001 => "vcom_tunnel",
        8008 | 8080 => "http_alt",
        8081 => "sunproxyadmin",
        8443 => "pcsync_https",
        8888 if tcp => "ddi_tcp_1",
        8888 => "ddi_udp_1",
        9000 => "cslistener",
        9001 => "etlservicemgr",
        9002 => "dynamid",
        9090 => "websm",
        9876 if tcp => "sd",
        9998 => "distinct32",
        9999 => "distinct",
        10000 => "ndmp",
        10001 => "scp_config",
        11111 => "vce",
        12345 => "italk",
        22222 if tcp => "easyengine",
        23456 if tcp => "aequus",
        23457 if tcp => "aequus_alt",
        30000 if tcp => "ndmps",
        31337 => "eldim",
        32768 => "filenet_tms",
        33333 if tcp => "dgi_serv",
        33434 => "traceroute",
        34567 if tcp => "dhanalakshmi",
        34567 => "edi_service",
        40000 => "safetynetp",
        43210 if tcp => "shaperai",
        43210 => "shaperai_disc",
        44444 if tcp => "cognex_dataman",
        45000 if tcp => "asmp",
        45000 => "asmp_mon",
        45678 => "eba",
        47808 => "bacnet",
        0
        | 2..=4
        | 6
        | 8
        | 10
        | 12
        | 81
        | 100
        | 143
        | 993
        | 1001
        | 1023
        | 1024
        | 4200..=4245
        | 4789
        | 6001..=6010
        | 6666..=6668
        | 6881
        | 9876
        | 12346..=12400
        | 13579
        | 22222
        | 23456
        | 23457
        | 30000
        | 33333
        | 40001..=40022
        | 40024..=40200
        | 42000..=42500
        | 44444
        | 45454
        | 47890
        | 49151..=65535 => return Ok(port.to_string()),
        _ => return Err(format!("Unsupported Scapy service lookup for port {port}")),
    };
    Ok(name.into())
}
