//! Offline packet relations. Times are signed microseconds; offsets use the earliest packet.
use super::graph::endpoints;
use crate::payload::Packet;
use std::fmt::Write;

struct Event {
    stamp: String,
    route: Option<(String, String, String)>,
}

fn events(packets: &[Packet], lengths: &[usize], times: &[i64]) -> Result<Vec<Event>, String> {
    if packets.len() > 32 {
        return Err("Relations support at most 32 packets".into());
    }
    if packets.len() != lengths.len() || packets.len() != times.len() {
        return Err("Expected one length and timestamp per packet".into());
    }
    let mut order: Vec<_> = (0..packets.len()).collect();
    order.sort_by_key(|&i| times[i]);
    let start = order.first().map_or(0, |&i| times[i]);
    order
        .into_iter()
        .map(|i| {
            if packets[i].layers.len() > 128 {
                return Err(format!("Packet {i} exceeds 128 headers"));
            }
            let elapsed = times[i]
                .checked_sub(start)
                .ok_or("Timestamp span overflow")?;
            Ok(Event {
                stamp: format!("#{i}  {} us  (+{elapsed} us)  {} B", times[i], lengths[i]),
                route: endpoints(&packets[i]),
            })
        })
        .collect()
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn svg(title: &str, width: usize, height: usize) -> String {
    let title = xml(title);
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img">
<title>{title}</title>
<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L10 5L0 10Z" fill="#50fa7b"/></marker></defs>
<rect width="100%" height="100%" fill="#282a36"/>
<g font-family="DejaVu Sans Mono, Liberation Mono, Courier New, monospace" font-size="14" text-anchor="middle" fill="#f8f8f2">
<text x="50%" y="30" font-size="17" fill="#bd93f9">{title}</text>
"##
    )
}

fn arrow(out: &mut String, x: usize, y: usize, to: usize, end: usize) {
    writeln!(out, r##"<path d="M{x} {y}L{to} {end}" stroke="#50fa7b" stroke-width="2" marker-end="url(#arrow)"/>"##).unwrap();
}

fn node(out: &mut String, x: usize, y: usize, width: usize, label: &str, color: &str) {
    writeln!(out, r##"<rect x="{}" y="{}" width="{width}" height="36" rx="8" fill="#44475a"/><text x="{x}" y="{}" fill="{color}">{}</text>"##, x-width/2, y-18, y+5, xml(label)).unwrap();
}

/// Stable chronological rows, including packets without usable addresses.
pub fn timeline(
    packets: &[Packet],
    lengths: &[usize],
    times_micros: &[i64],
    format: &str,
) -> Result<String, String> {
    let rows: Vec<_> = events(packets, lengths, times_micros)?
        .into_iter()
        .map(|event| {
            let route = match event.route {
                Some((src, dst, kind)) => format!("{src} → {dst}  |  {kind}"),
                None => "no endpoints".into(),
            };
            format!("{}  |  {route}", event.stamp)
        })
        .collect();
    let title = format!("Timeline / {} packets", rows.len());
    match format {
        "text" => Ok(std::iter::once(title)
            .chain(rows)
            .collect::<Vec<_>>()
            .join("\n")),
        "svg" => {
            let width = rows.iter().map(String::len).max().unwrap_or(0) * 9 + 90;
            let mut out = svg(&title, width.max(480), 60 + rows.len() * 44);
            if rows.len() > 1 {
                arrow(&mut out, 28, 72, 28, 72 + (rows.len() - 1) * 44);
            }
            for (i, row) in rows.iter().enumerate() {
                let y = 72 + i * 44;
                writeln!(out, r##"<circle cx="28" cy="{y}" r="5" fill="#ff79c6"/><text x="50" y="{}" text-anchor="start">{}</text>"##, y+5, xml(row)).unwrap();
            }
            out.push_str("</g></svg>");
            Ok(out)
        }
        _ => Err("Expected timeline format: text or svg".into()),
    }
}

// Keep each port attached to its address when matching the reverse direction.
fn peers<'a>(src: &str, dst: &str, kind: &'a str) -> (String, String, &'a str) {
    if let Some((protocol, ports)) = kind.split_once(' ')
        && matches!(protocol, "TCP" | "UDP")
        && let Some((a, b)) = ports.split_once(" to ")
    {
        let socket = |addr: &str, port: &str| {
            if addr.contains(':') {
                format!("[{addr}]:{port}")
            } else {
                format!("{addr}:{port}")
            }
        };
        return (socket(src, a), socket(dst, b), protocol);
    }
    (src.into(), dst.into(), kind)
}

struct Session<'a> {
    left: String,
    right: String,
    protocol: &'a str,
    messages: Vec<(bool, String)>,
}

/// Sessions and their left-hand peers are ordered by first observation.
pub fn sequence(
    packets: &[Packet],
    lengths: &[usize],
    times_micros: &[i64],
    format: &str,
) -> Result<String, String> {
    let rows = events(packets, lengths, times_micros)?;
    let mut sessions: Vec<Session<'_>> = Vec::new();
    let mut skipped = 0;
    for row in &rows {
        let Some((src, dst, kind)) = &row.route else {
            skipped += 1;
            continue;
        };
        let (a, b, protocol) = peers(src, dst, kind);
        let message = format!("{}  |  {kind}", row.stamp);
        if let Some(session) = sessions.iter_mut().find(|s| {
            s.protocol == protocol
                && ((s.left == a && s.right == b) || (s.left == b && s.right == a))
        }) {
            session.messages.push((session.left == a, message));
        } else {
            sessions.push(Session {
                left: a,
                right: b,
                protocol,
                messages: vec![(true, message)],
            });
        }
    }
    let title = format!("Sequence / {} sessions / {skipped} skipped", sessions.len());
    let height = 60 + sessions.len() * 100 + (rows.len() - skipped) * 52;
    let mut out = match format {
        "svg" => svg(&title, 2000, height),
        "text" => title,
        _ => return Err("Expected sequence format: text or svg".into()),
    };
    let mut y = 60;
    for (i, session) in sessions.iter().enumerate() {
        let heading = format!("Session {} / {}", i + 1, session.protocol);
        let (left, right) = (&session.left, &session.right);
        if format == "text" {
            write!(out, "\n{heading}: {left} ↔ {right}").unwrap();
        } else {
            writeln!(
                out,
                r##"<text x="1000" y="{y}" fill="#ff79c6">{}</text>"##,
                xml(&heading)
            )
            .unwrap();
            for (x, label) in [(340, left), (1660, right)] {
                node(&mut out, x, y + 30, 650, label, "#8be9fd");
                writeln!(
                    out,
                    r##"<path d="M{x} {}v{}" stroke="#6272a4" stroke-dasharray="5 5"/>"##,
                    y + 48,
                    session.messages.len() * 52
                )
                .unwrap();
            }
        }
        y += 88;
        for (forward, message) in &session.messages {
            if format == "text" {
                write!(out, "\n  {} {message}", if *forward { "→" } else { "←" }).unwrap();
            } else {
                let (from, to) = if *forward { (340, 1660) } else { (1660, 340) };
                arrow(&mut out, from, y, to, y);
                writeln!(
                    out,
                    r#"<text x="1000" y="{}">{}</text>"#,
                    y - 10,
                    xml(message)
                )
                .unwrap();
            }
            y += 52;
        }
        y += 12;
    }
    if format == "svg" {
        out.push_str("</g></svg>");
    }
    Ok(out)
}

fn intern<'a>(nodes: &mut Vec<&'a str>, label: &'a str) -> usize {
    if let Some(id) = nodes.iter().position(|&s| s == label) {
        return id;
    }
    nodes.push(label);
    nodes.len() - 1
}

fn dot_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// One event per addressed packet, with shared addresses in separate role columns.
pub fn afterglow(
    packets: &[Packet],
    lengths: &[usize],
    times_micros: &[i64],
    format: &str,
) -> Result<String, String> {
    let rows = events(packets, lengths, times_micros)?;
    let mut sources = Vec::new();
    let mut destinations = Vec::new();
    let mut paths = Vec::new();
    for row in &rows {
        if let Some((src, dst, kind)) = &row.route {
            paths.push((
                intern(&mut sources, src),
                format!("{kind}  |  {}", row.stamp),
                intern(&mut destinations, dst),
            ));
        }
    }
    let title = format!(
        "Afterglow / {} events / {} skipped",
        paths.len(),
        rows.len() - paths.len()
    );
    let mut out = match format {
        "text" => title,
        "dot" => format!(
            "digraph Afterglow {{\n  rankdir=LR;\n  label=\"{title}\";\n{}\n",
            super::graph::DOT_THEME
        ),
        "svg" => svg(&title, 2200, 90 + paths.len() * 56),
        _ => return Err("Expected afterglow format: text, dot or svg".into()),
    };
    let center = |i: usize, count: usize| 80 + (2 * i + 1) * 28 * paths.len() / count;
    if format == "svg" {
        for (x, label) in [(210, "Source"), (1100, "Event"), (1990, "Destination")] {
            writeln!(
                out,
                r##"<text x="{x}" y="62" fill="#f8f8f2">{label}</text>"##
            )
            .unwrap();
        }
    }
    for (prefix, nodes, x, color) in [
        ("s", &sources, 210, "#8be9fd"),
        ("d", &destinations, 1990, "#ff79c6"),
    ] {
        for (i, label) in nodes.iter().enumerate() {
            if format == "dot" {
                writeln!(
                    out,
                    "  {prefix}{i} [shape=box,label=\"{}\"];",
                    dot_label(label)
                )
                .unwrap();
            } else if format == "svg" {
                node(&mut out, x, center(i, nodes.len()), 390, label, color);
            }
        }
    }
    for (i, (src, event, dst)) in paths.iter().enumerate() {
        match format {
            "text" => write!(
                out,
                "\n{} → {event} → {}",
                sources[*src], destinations[*dst]
            )
            .unwrap(),
            "dot" => writeln!(
                out,
                "  e{i} [label=\"{}\"];\n  s{src} -> e{i};\n  e{i} -> d{dst};",
                dot_label(event)
            )
            .unwrap(),
            _ => {
                let y = center(i, paths.len());
                node(&mut out, 1100, y, 1140, event, "#f1fa8c");
                arrow(&mut out, 405, center(*src, sources.len()), 530, y);
                arrow(&mut out, 1670, y, 1795, center(*dst, destinations.len()));
            }
        }
    }
    match format {
        "svg" => out.push_str("</g></svg>"),
        "dot" => out.push('}'),
        _ => (),
    }
    Ok(out)
}
