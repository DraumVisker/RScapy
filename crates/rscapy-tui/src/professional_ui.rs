use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph},
};

use crate::dracula;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Navigation {
    Editor,
    Console,
    History,
    Help,
    Capture,
}

#[derive(Debug, Clone, Copy)]
pub struct TabRegion {
    pub navigation: Navigation,
    pub area: Rect,
}

pub fn navigation_label(navigation: Navigation) -> &'static str {
    match navigation {
        Navigation::Editor => " F1 Editor ",
        Navigation::Console => " F2 Console ",
        Navigation::History => " F3 History ",
        Navigation::Help => " F4 Help ",
        Navigation::Capture => " Capture Files ",
    }
}

pub fn navigation_regions(area: Rect, capture: bool) -> Vec<TabRegion> {
    if area.height == 0 {
        return Vec::new();
    }

    let mut items = vec![
        Navigation::Editor,
        Navigation::Console,
        Navigation::History,
        Navigation::Help,
    ];

    if capture {
        items.insert(2, Navigation::Capture);
    }

    let mut x = area.x;

    let mut regions = Vec::new();

    for navigation in items {
        let width = navigation_label(navigation).len() as u16;

        if x.saturating_add(width) > area.right() {
            break;
        }

        regions.push(TabRegion {
            navigation,
            area: Rect::new(x, area.y, width, 1),
        });

        x = x.saturating_add(width + 1);
    }

    regions
}

pub fn navigation_at(regions: &[TabRegion], x: u16, y: u16) -> Option<Navigation> {
    regions
        .iter()
        .find(|region| crate::scroll_engine::contains(region.area, x, y))
        .map(|region| region.navigation)
}

pub fn render_navigation(
    frame: &mut Frame,
    area: Rect,
    active: Navigation,
    capture: bool,
) -> Vec<TabRegion> {
    frame.render_widget(Block::default().style(dracula::chrome()), area);

    let regions = navigation_regions(area, capture);

    for region in &regions {
        let style = if region.navigation == active {
            Style::default()
                .fg(dracula::CHROME)
                .bg(dracula::PURPLE)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(dracula::FOREGROUND)
                .bg(dracula::SURFACE)
        };

        frame.render_widget(
            Paragraph::new(navigation_label(region.navigation)).style(style),
            region.area,
        );
    }

    regions
}

pub fn render_header(frame: &mut Frame, area: Rect, armed: bool, version: &str, target: &str) {
    let network_color = if armed {
        dracula::ORANGE
    } else {
        dracula::GREEN
    };

    let network = if armed { " LIVE ARMED " } else { " OFFLINE " };

    let line = Line::from(vec![
        Span::styled(
            " RSCAPY ",
            Style::default()
                .fg(dracula::CHROME)
                .bg(dracula::PURPLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " PACKET MANIPULATION FRAMEWORK ",
            Style::default().fg(dracula::FOREGROUND),
        ),
        Span::styled(
            network,
            Style::default()
                .fg(dracula::CHROME)
                .bg(network_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  v{version}"),
            Style::default().fg(dracula::COMMENT),
        ),
        Span::styled(
            format!("  Inspect: {target}"),
            Style::default().fg(dracula::CYAN),
        ),
    ]);

    frame.render_widget(Paragraph::new(line).style(dracula::chrome()), area);
}

pub fn render_status(frame: &mut Frame, area: Rect, status: &str, focus: &str, armed: bool) {
    let color = dracula::status_color(armed, status.to_ascii_lowercase().contains("failed"));

    let line = Line::from(vec![
        Span::styled(
            " STATUS ",
            Style::default()
                .fg(dracula::CHROME)
                .bg(color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  {status}"), Style::default().fg(color)),
        Span::styled(
            format!("  |  Focus: {focus}"),
            Style::default().fg(dracula::CYAN),
        ),
    ]);

    frame.render_widget(Paragraph::new(line).style(dracula::chrome()), area);
}

pub fn render_shortcuts(frame: &mut Frame, area: Rect, capture: bool) {
    let mut shortcuts = vec![
        ("F5", "Run"),
        ("F6", "Inspector"),
        ("F7", "Hex"),
        ("F8", "Complete"),
        ("F9", "Clear"),
        ("F10", "Exit"),
    ];

    if capture {
        shortcuts.push(("Ctrl+4", "Live Capture"));
    }

    shortcuts.push(("F12", "Network"));

    let mut spans = Vec::new();

    for (key, label) in shortcuts {
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default().fg(dracula::CHROME).bg(dracula::PURPLE),
        ));

        spans.push(Span::styled(
            format!(" {label}  "),
            Style::default().fg(dracula::FOREGROUND),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(dracula::chrome()),
        area,
    );
}

pub fn inspector_line(line: &str) -> Line<'static> {
    let trimmed = line.trim();

    let lower = trimmed.to_ascii_lowercase();

    let has_error =
        lower.contains("invalid") || (lower.contains("error") && !lower.contains("errors: 0"));

    let color = if has_error {
        dracula::RED
    } else if lower.contains("checksum") && lower.contains("valid") {
        dracula::GREEN
    } else if trimmed.starts_with("IPv4")
        || trimmed.starts_with("IPv6")
        || trimmed.starts_with("Ethernet")
    {
        dracula::PURPLE
    } else if trimmed.starts_with("UDP")
        || trimmed.starts_with("TCP")
        || trimmed.starts_with("ICMP")
        || trimmed.starts_with("DNS")
    {
        dracula::CYAN
    } else if lower.contains("payload") {
        dracula::YELLOW
    } else {
        dracula::FOREGROUND
    };

    if let Some((key, value)) = line.split_once(":") {
        Line::from(vec![
            Span::styled(format!("{key}:"), Style::default().fg(dracula::CYAN)),
            Span::styled(value.to_owned(), Style::default().fg(color)),
        ])
    } else {
        Line::styled(line.to_owned(), Style::default().fg(color))
    }
}

pub fn hex_line(line: &str) -> Line<'static> {
    if let Some((offset, rest)) = line.split_once("  ") {
        let mut spans = vec![
            Span::styled(offset.to_owned(), Style::default().fg(dracula::COMMENT)),
            Span::raw("  "),
        ];

        if let Some((hex, ascii)) = rest.split_once("|") {
            spans.push(Span::styled(
                hex.to_owned(),
                Style::default().fg(dracula::CYAN),
            ));

            spans.push(Span::styled(
                format!("|{ascii}"),
                Style::default().fg(dracula::YELLOW),
            ));
        } else {
            spans.push(Span::styled(
                rest.to_owned(),
                Style::default().fg(dracula::CYAN),
            ));
        }

        Line::from(spans)
    } else {
        Line::styled(line.to_owned(), Style::default().fg(dracula::CYAN))
    }
}
