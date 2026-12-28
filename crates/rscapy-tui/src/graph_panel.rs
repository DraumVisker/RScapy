//! Modal, read-only view of a single runtime chart snapshot.
use crate::dracula as d;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Position, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Paragraph},
};

const MODES: [&str; 9] = [
    "layers",
    "conversations",
    "timeline",
    "sequence",
    "afterglow",
    "protocols",
    "histogram",
    "bandwidth",
    "length",
];

#[derive(Default)]
pub(crate) struct GraphPanel {
    mode: usize,
    title: String,
    failed: bool,
    rows: Vec<String>,
    selected: usize,
    top: usize,
    pan: u16,
    zoom: usize,
    viewport: Rect,
    max_pan: u16,
}

impl GraphPanel {
    pub(crate) fn mode(&self) -> Option<&'static str> {
        (!self.failed).then_some(MODES[self.mode])
    }
    pub fn toggle(key: KeyEvent) -> bool {
        key.modifiers == KeyModifiers::ALT && key.code == KeyCode::Char('g')
    }

    pub fn new(preview: impl FnOnce(&str) -> Result<String, String>) -> Self {
        let mut panel = Self::default();
        panel.load(0, preview(MODES[0]));
        panel
    }

    fn load(&mut self, mode: usize, snapshot: Result<String, String>) {
        let failed = snapshot.is_err();
        let text = snapshot.unwrap_or_else(|message| message);
        let mut lines = text.lines().map(str::trim).filter(|s| !s.is_empty());
        let title = if failed {
            "Preview unavailable"
        } else {
            lines.next().unwrap_or("No data")
        };
        let mut rows: Vec<_> = lines.filter(|s| *s != "↓").map(str::to_owned).collect();
        if rows.is_empty() {
            rows.push("No rows. Try another chart or select data in the workspace.".into());
        }
        *self = Self {
            mode,
            title: title.into(),
            failed,
            rows,
            zoom: 1,
            viewport: self.viewport,
            ..Self::default()
        };
        self.measure();
    }

    fn select(&mut self, index: usize) {
        self.selected = index.min(self.rows.len().saturating_sub(1));
        let page = usize::from(self.viewport.height.max(1));
        self.top = self
            .top
            .min(self.rows.len().saturating_sub(page))
            .clamp((self.selected + 1).saturating_sub(page), self.selected);
    }

    fn move_by(&mut self, delta: isize) {
        self.select(self.selected.saturating_add_signed(delta));
    }

    fn pan_by(&mut self, delta: i16) {
        self.pan = self.pan.saturating_add_signed(delta).min(self.max_pan);
    }

    pub fn key(&mut self, key: KeyEvent, preview: impl FnOnce(&str) -> Result<String, String>) {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }
        let page = self.viewport.height.max(1) as isize;
        let mode = match key.code {
            KeyCode::Tab => Some((self.mode + 1) % MODES.len()),
            KeyCode::BackTab => Some((self.mode + MODES.len() - 1) % MODES.len()),
            KeyCode::Char(c @ '1'..='9') => Some(c as usize - '1' as usize),
            _ => None,
        };
        if let Some(mode) = mode {
            if mode != self.mode {
                self.load(mode, preview(MODES[mode]));
            }
            return;
        }
        match key.code {
            KeyCode::Up => self.move_by(-1),
            KeyCode::Down => self.move_by(1),
            KeyCode::PageUp => self.move_by(-page),
            KeyCode::PageDown => self.move_by(page),
            KeyCode::Home => self.select(0),
            KeyCode::End => self.select(usize::MAX),
            KeyCode::Left => self.pan_by(-4),
            KeyCode::Right => self.pan_by(4),
            KeyCode::Char(c @ ('+' | '=' | '-' | '0')) => {
                self.zoom = match c {
                    '0' => 1,
                    '-' => self.zoom.saturating_sub(1).max(1),
                    _ => (self.zoom + 1).min(8),
                };
                self.pan = 0;
                self.measure();
            }
            _ => {}
        }
    }

    pub fn mouse(&mut self, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::ScrollUp => self.move_by(-3),
            MouseEventKind::ScrollDown => self.move_by(3),
            MouseEventKind::ScrollLeft => self.pan_by(-4),
            MouseEventKind::ScrollRight => self.pan_by(4),
            MouseEventKind::Down(MouseButton::Left)
                if self
                    .viewport
                    .contains(Position::new(mouse.column, mouse.row)) =>
            {
                let index = self.top + usize::from(mouse.row - self.viewport.y);
                if index < self.rows.len() {
                    self.select(index);
                }
            }
            _ => {}
        }
    }

    // Recompute the horizontal range only on chart, zoom or size changes.
    fn measure(&mut self) {
        let width = self
            .rows
            .iter()
            .map(|row| self.plot(row).width())
            .max()
            .unwrap_or(0);
        self.max_pan = width
            .saturating_sub(self.viewport.width.into())
            .min(u16::MAX as usize) as u16;
        self.pan = self.pan.min(self.max_pan);
        self.select(self.selected);
    }

    fn plot<'a>(&self, row: &'a str) -> Line<'a> {
        if self.failed {
            return Line::styled(row, Style::default().fg(d::RED));
        }
        // Chart text ends with a 32-cell bar or one spark glyph per sample.
        // Keep missing samples (·) aligned when magnifying the series.
        if let Some((label, series)) = row.rsplit_once("  ")
            && series.chars().all(|c| matches!(c, '▁'..='█' | '·'))
        {
            let label = Span::styled(format!("{label}  "), d::CYAN);
            let plot = if matches!(MODES[self.mode], "protocols" | "histogram") {
                let track = usize::from(self.viewport.width)
                    .saturating_sub(label.width())
                    .clamp(1, 96);
                "█".repeat((series.chars().count() * track * self.zoom).div_ceil(32))
            } else {
                series
                    .chars()
                    .flat_map(|c| std::iter::repeat_n(c, self.zoom))
                    .collect()
            };
            return Line::from(vec![label, Span::styled(plot, d::GREEN)]);
        }
        let mut spans = Vec::new();
        if self.mode == 0 {
            spans.push(Span::styled(
                format!("↓{}◆ ", "─".repeat(self.zoom - 1)),
                d::PINK,
            ));
        }
        let mut rest = row;
        let rail = "─".repeat(self.zoom);
        while let Some(i) = rest.find(['→', '←', '↔', '|']) {
            let (label, tail) = rest.split_at(i);
            spans.push(Span::styled(label, d::CYAN));
            let ch = tail.chars().next().unwrap();
            rest = &tail[ch.len_utf8()..];
            let edge = match ch {
                '→' => format!("{rail}▶"),
                '←' => format!("◀{rail}"),
                '↔' => format!("◀{rail}▶"),
                _ => "│".into(),
            };
            spans.push(Span::styled(edge, d::PINK));
        }
        spans.push(Span::styled(rest, d::CYAN));
        Line::from(spans)
    }

    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        frame.render_widget(Block::default().style(d::base()), area);
        if area.is_empty() {
            return;
        }
        let wide = area.width >= 76 && area.height >= 13;
        let sidebar = if wide { 19 } else { 0 };
        let header = if area.height >= 5 { 2 } else { 1 };
        let footer = u16::from(area.height >= 3);
        let line = |y| Rect::new(area.x, y, area.width, 1);
        let status = format!(
            " {} {} · {}× · {}/{} · x:{}  │  Graphs · read-only  │  Esc back",
            self.mode + 1,
            MODES[self.mode],
            self.zoom,
            self.selected + 1,
            self.rows.len(),
            self.pan
        );
        frame.render_widget(Paragraph::new(status).style(d::title_style()), line(area.y));
        if header == 2 {
            frame.render_widget(
                Paragraph::new(self.title.as_str()).style(d::chrome().fg(if self.failed {
                    d::RED
                } else {
                    d::YELLOW
                })),
                line(area.y + 1),
            );
        }
        if wide {
            for (i, mode) in MODES.iter().enumerate() {
                let style = if i == self.mode {
                    d::surface().bg(d::PURPLE).fg(d::CHROME)
                } else {
                    d::surface().fg(d::CYAN)
                };
                frame.render_widget(
                    Paragraph::new(format!(" {} {mode}", i + 1)).style(style),
                    Rect::new(area.x, area.y + header + i as u16, sidebar - 1, 1),
                );
            }
        }
        let viewport = Rect::new(
            area.x + sidebar,
            area.y + header,
            area.width - sidebar,
            area.height.saturating_sub(header + footer),
        );
        if self.viewport != viewport {
            self.viewport = viewport;
            self.measure();
        }
        for (offset, row) in self
            .rows
            .iter()
            .skip(self.top)
            .take(viewport.height.into())
            .enumerate()
        {
            let style = if self.selected == self.top + offset {
                d::surface().bg(d::CURRENT_LINE)
            } else {
                d::surface()
            };
            frame.render_widget(
                Paragraph::new(self.plot(row))
                    .style(style)
                    .scroll((0, self.pan)),
                Rect::new(viewport.x, viewport.y + offset as u16, viewport.width, 1),
            );
        }
        if footer != 0 {
            let hints = if area.width >= 75 {
                " x export  Esc back  Tab/⇧Tab or 1–9 chart  ↑↓ row  ←→ pan  +/- zoom  0 reset  PgUp/Dn"
            } else {
                "x export  Esc back  Tab chart  ↑↓ row  +/- zoom  ←→ pan  0 reset"
            };
            frame.render_widget(
                Paragraph::new(hints).style(d::chrome().fg(d::GREEN)),
                line(area.bottom() - 1),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    fn draw(panel: &mut GraphPanel, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| panel.render(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn local(panel: &mut GraphPanel, code: KeyCode) {
        panel.key(KeyEvent::new(code, KeyModifiers::NONE), |_| {
            panic!("unexpected preview")
        });
    }

    #[test]
    fn mode_order_wrap_and_snapshot_isolation() {
        assert!(GraphPanel::toggle(KeyEvent::new(
            KeyCode::Char('g'),
            KeyModifiers::ALT
        )));
        assert!(!GraphPanel::toggle(KeyEvent::new(
            KeyCode::Char('g'),
            KeyModifiers::CONTROL
        )));
        let mut seen = Vec::new();
        let mut preview = |mode: &str| {
            seen.push(mode.to_owned());
            Ok(format!("Title\n{mode}"))
        };
        let mut panel = GraphPanel::new(&mut preview);
        for _ in 0..9 {
            panel.key(
                KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
                &mut preview,
            );
        }
        panel.key(
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            &mut preview,
        );
        assert_eq!(panel.rows, ["length"]);
        panel.key(
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
            &mut preview,
        );
        assert_eq!(
            seen,
            [
                "layers",
                "conversations",
                "timeline",
                "sequence",
                "afterglow",
                "protocols",
                "histogram",
                "bandwidth",
                "length",
                "layers",
                "length",
                "timeline"
            ]
        );
        for key in [
            KeyCode::Char('3'),
            KeyCode::F(5),
            KeyCode::F(12),
            KeyCode::Enter,
        ] {
            local(&mut panel, key);
        }
        assert_eq!(panel.rows, ["timeline"]);
    }

    #[test]
    fn scrolling_click_and_resize_keep_selection_visible() {
        let mut panel =
            GraphPanel::new(|_| Ok(format!("Title\n{}", "a very long row of data\n".repeat(20))));
        draw(&mut panel, 12, 7);
        local(&mut panel, KeyCode::PageDown);
        assert_eq!(panel.selected, 4);
        local(&mut panel, KeyCode::End);
        assert_eq!((panel.selected, panel.top), (19, 16));
        panel.mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 1,
            row: 3,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(panel.selected, 17);
        local(&mut panel, KeyCode::Right);
        assert_eq!(panel.pan, 4);
        draw(&mut panel, 1, 1);
        let wide = draw(&mut panel, 100, 25);
        assert_eq!((panel.top, panel.pan), (0, 0));
        assert!(wide.contains("conversations") && wide.contains("Esc back"));
        local(&mut panel, KeyCode::Home);
        local(&mut panel, KeyCode::Up);
        assert_eq!(panel.selected, 0);
    }

    #[test]
    fn directed_rows_bars_and_sparks_zoom_without_reloading() {
        let mut panel = GraphPanel::new(|_| Ok("Layers\nEther\n  ↓\nIP".into()));
        assert_eq!(panel.rows, ["Ether", "IP"]);
        panel.load(4, Ok("Afterglow\na → event → b".into()));
        local(&mut panel, KeyCode::Char('+'));
        assert!(draw(&mut panel, 42, 6).contains("a ──▶ event ──▶ b"));
        panel.load(5, Ok(format!("Protocols\nTCP  5  {}", "█".repeat(32))));
        assert_eq!(panel.max_pan, 0);
        local(&mut panel, KeyCode::Char('='));
        assert!(panel.max_pan > 0);
        panel.load(8, Ok("Length\nbytes  ·▁█".into()));
        local(&mut panel, KeyCode::Char('+'));
        assert!(draw(&mut panel, 42, 6).contains("··▁▁██"));
        local(&mut panel, KeyCode::Char('0'));
        assert_eq!(panel.zoom, 1);
    }

    #[test]
    fn errors_and_empty_results_replace_previous_data() {
        let mut panel = GraphPanel::new(|_| Err("Select a packet".into()));
        assert!(draw(&mut panel, 40, 6).contains("Select a packet"));
        panel.load(1, Ok(String::new()));
        let empty = draw(&mut panel, 40, 6);
        assert!(empty.contains("No rows") && !empty.contains("Select a packet"));
    }
}
