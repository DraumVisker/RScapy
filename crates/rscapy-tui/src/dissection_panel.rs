use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Margin, Position, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

use rscapy_packet::analysis::dissection::Dissection;

use crate::dracula as d;

mod editor;

const OFFSET_WIDTH: usize = 10;

pub(crate) struct DissectionPanel {
    data: Dissection,
    editor: editor::Editor,
    details: Vec<(usize, String)>,
    folded: std::collections::BTreeSet<usize>,
    rows: Vec<usize>,
    selected: usize,
    top: usize,
    hex_top: usize,
    field_height: usize,
    hex_height: usize,
    bytes_per_row: usize,
    zoom: usize,
    field_area: Rect,
    byte_area: Rect,
    clicked: Option<usize>,
    message: String,
}

impl DissectionPanel {
    pub fn toggle(key: KeyEvent) -> bool {
        key.modifiers == KeyModifiers::ALT && key.code == KeyCode::Char(char::from(100))
    }

    pub fn new(snapshot: Result<Dissection, String>) -> Self {
        let data = snapshot.unwrap_or_else(|error| Dissection::raw(&[], error));

        Self {
            rows: (0..data.fields.len()).collect(),
            details: Vec::new(),
            folded: Default::default(),
            editor: Default::default(),
            data,
            selected: 0,
            top: 0,
            hex_top: 0,
            field_height: 1,
            hex_height: 1,
            bytes_per_row: 16,
            zoom: 16,
            field_area: Rect::default(),
            byte_area: Rect::default(),
            clicked: None,
            message: String::new(),
        }
    }

    fn layer(&self, index: usize) -> usize {
        self.details.get(index).map_or(0, |item| item.0)
    }

    fn rebuild_rows(&mut self) {
        let mut rows: Vec<_> = (0..self.data.fields.len()).collect();
        rows.sort_by_key(|&i| self.layer(i));
        let mut last = None;
        rows.retain(|&i| {
            let layer = self.layer(i);
            let first = last.replace(layer) != Some(layer);
            first || !self.folded.contains(&layer)
        });
        self.rows = rows;
    }

    fn row(&self) -> usize {
        self.rows
            .iter()
            .position(|&i| i == self.selected)
            .unwrap_or(0)
    }

    fn select_row(&mut self, row: usize) {
        if let Some(&index) = self.rows.get(row).or_else(|| self.rows.last()) {
            self.select(index);
        }
    }

    fn toggle_layer(&mut self) {
        if self.rows.is_empty() {
            return;
        }
        let layer = self.layer(self.selected);
        if !self.folded.remove(&layer) {
            self.folded.insert(layer);
        }
        self.rebuild_rows();
        if let Some(&index) = self.rows.iter().find(|&&i| self.layer(i) == layer) {
            self.select(index);
        }
    }

    fn select(&mut self, index: usize) {
        self.clicked = None;
        self.message.clear();
        self.selected = index.min(self.data.fields.len().saturating_sub(1));

        let row = self.row();
        self.top = self
            .top
            .clamp((row + 1).saturating_sub(self.field_height.max(1)), row);

        if let Some(range) = self
            .data
            .fields
            .get(self.selected)
            .and_then(|field| field.byte_range())
        {
            self.hex_top = range.start / self.bytes_per_row;
        }
    }

    pub(crate) fn can_export(&self) -> bool {
        self.editor.input.is_none() && !self.editor.comparing
    }
    pub(crate) fn snapshot(&self, format: &str) -> Result<Vec<u8>, String> {
        match format {
            "svg" => self.data.svg().map(String::into_bytes),
            "png" => self.data.png(),
            _ => Err("Invalid export format".into()),
        }
    }
    fn export(&mut self, format: &str) {
        use std::path::Path;
        use std::time::{SystemTime, UNIX_EPOCH};

        let result = (|| -> Result<String, String> {
            let directory = Path::new(".local/dissection");

            std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;

            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| error.to_string())?
                .as_nanos();

            let path = directory.join(format!("packet-{time}.{format}"));

            crate::unified_runtime::export::save(&path, &self.snapshot(format)?)
        })();

        self.message = result.unwrap_or_else(|error| format!("Export failed: {error}"));
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return;
        }

        let last_hex = self
            .data
            .bytes
            .len()
            .div_ceil(self.bytes_per_row)
            .saturating_sub(1);

        match key.code {
            KeyCode::Up => {
                self.select_row(self.row().saturating_sub(1));
            }

            KeyCode::Down => {
                self.select_row(self.row().saturating_add(1));
            }

            KeyCode::PageUp => {
                self.select_row(self.row().saturating_sub(self.field_height));
            }

            KeyCode::PageDown => {
                self.select_row(self.row().saturating_add(self.field_height));
            }

            KeyCode::Home => self.select_row(0),
            KeyCode::End => self.select_row(usize::MAX),
            KeyCode::Enter => self.toggle_layer(),

            KeyCode::Left => {
                self.hex_top = self.hex_top.saturating_sub(1);
            }

            KeyCode::Right => {
                self.hex_top = self.hex_top.saturating_add(1).min(last_hex);
            }

            KeyCode::Char(c) if c == char::from(43) => {
                self.zoom = (self.bytes_per_row / 2).max(4);
            }

            KeyCode::Char(c) if c == char::from(45) => {
                self.zoom = (self.zoom * 2).min(16);
            }

            KeyCode::Char(c) if c == char::from(115) => {
                self.export("svg");
            }

            KeyCode::Char(c) if c == char::from(112) => {
                self.export("png");
            }

            _ => {}
        }
    }

    fn ascii_start(&self) -> usize {
        OFFSET_WIDTH + self.bytes_per_row * 3 + 1
    }

    fn click(&mut self, pos: Position) {
        if self.field_area.contains(pos) {
            let index = self.top + usize::from(pos.y - self.field_area.y);
            if index < self.rows.len() {
                self.select_row(index);
                if pos.x == self.field_area.x + 2 {
                    self.toggle_layer();
                }
            }
            return;
        }
        if !self.byte_area.contains(pos) {
            return;
        }
        let x = usize::from(pos.x - self.byte_area.x);
        let column = if x >= self.ascii_start() {
            x - self.ascii_start()
        } else if x >= OFFSET_WIDTH && (x - OFFSET_WIDTH) % 3 < 2 {
            (x - OFFSET_WIDTH) / 3
        } else {
            return;
        };
        let row = self.hex_top + usize::from(pos.y - self.byte_area.y);
        let offset = row * self.bytes_per_row + column;
        if column >= self.bytes_per_row || offset >= self.data.bytes.len() {
            return;
        }
        let start = if self.clicked == Some(offset) {
            self.selected + 1
        } else {
            0
        };
        let count = self.data.fields.len();
        let field = (start..count)
            .chain(0..start.min(count))
            .find(|&index| self.data.fields[index].contains_byte(offset));
        if let Some(index) = field {
            let top = self.hex_top;
            if self.folded.remove(&self.layer(index)) {
                self.rebuild_rows();
            }
            self.select(index);
            self.hex_top = top;
            self.message = format!("Byte {offset} | Click again to cycle shared fields");
        } else {
            self.message = format!("Byte {offset} | No mapped field");
        }
        self.clicked = Some(offset);
    }

    pub fn mouse(&mut self, mouse: MouseEvent) {
        if self.editor.input.is_some() || self.editor.comparing {
            return;
        }
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                self.click(Position::new(mouse.column, mouse.row))
            }
            MouseEventKind::ScrollUp => {
                self.select_row(self.row().saturating_sub(3));
            }

            MouseEventKind::ScrollDown => {
                self.select_row(self.row().saturating_add(3));
            }

            MouseEventKind::ScrollLeft => {
                self.hex_top = self.hex_top.saturating_sub(1);
            }

            MouseEventKind::ScrollRight => {
                let last = self
                    .data
                    .bytes
                    .len()
                    .div_ceil(self.bytes_per_row)
                    .saturating_sub(1);

                self.hex_top = self.hex_top.saturating_add(1).min(last);
            }

            _ => {}
        }
    }

    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();

        frame.render_widget(Block::default().style(d::base()), area);

        let regions = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(3),
                Constraint::Length(5),
            ])
            .split(area);

        frame.render_widget(
            Paragraph::new(self.data.summary())
                .style(Style::default().fg(d::PURPLE))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Graphical Packet Dissection "),
                ),
            regions[0],
        );

        if self.editor.comparing {
            self.draw_diff(frame, regions[1]);
            frame.render_widget(
                Paragraph::new(
                    "Original document vs current copy. -- means absent. Archive unchanged.",
                ),
                regions[2],
            );
            return;
        }
        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(regions[1]);

        self.field_area = columns[0].inner(Margin::new(1, 1));
        self.byte_area = columns[1].inner(Margin::new(1, 1));
        self.field_height = usize::from(self.field_area.height).max(1);
        self.hex_height = usize::from(self.byte_area.height).max(1);
        self.top = self
            .top
            .max((self.row() + 1).saturating_sub(self.field_height));
        let width = usize::from(self.byte_area.width);
        let fit = [16, 8, 4, 2, 1]
            .into_iter()
            .find(|n| OFFSET_WIDTH + 4 * n < width)
            .unwrap_or(1);
        let first = self.hex_top * self.bytes_per_row;
        let anchor = self.clicked.filter(|offset| {
            (first..first + self.hex_height * self.bytes_per_row).contains(offset)
        });
        self.bytes_per_row = self.zoom.min(fit);
        self.hex_top = first / self.bytes_per_row;
        if let Some(offset) = anchor {
            self.hex_top = self
                .hex_top
                .max((offset / self.bytes_per_row + 1).saturating_sub(self.hex_height));
        }

        let palette = [
            d::PURPLE,
            d::CYAN,
            d::GREEN,
            d::ORANGE,
            d::PINK,
            d::YELLOW,
            d::CYAN,
            d::RED,
        ];

        let selected = self.data.fields.get(self.selected).filter(|field| {
            self.clicked
                .is_none_or(|offset| field.contains_byte(offset))
        });
        let mut field_lines = Vec::new();

        for (row, &index) in self
            .rows
            .iter()
            .enumerate()
            .skip(self.top)
            .take(self.field_height)
        {
            let field = &self.data.fields[index];
            let layer = self.layer(index);
            let first = row == 0 || self.layer(self.rows[row - 1]) != layer;
            let range = field.bit_offset.zip(field.bit_length).map_or_else(
                || "unknown".into(),
                |(offset, bits)| format!("{}.{} +{}b", offset / 8, offset % 8, bits,),
            );

            let active = index == self.selected && selected.is_some();
            let marker = if active { ">" } else { " " };
            let decoded = self.details.get(index).map_or("", |item| item.1.as_str());
            let value = if self.folded.contains(&layer) {
                format!("{marker} + {} #{layer}", field.layer)
            } else {
                let branch = if first {
                    format!("- {} #{layer} ", field.layer)
                } else {
                    "  └ ".into()
                };
                format!("{marker} {branch}{} = {decoded} [{range}]", field.name)
            };

            let style = if active {
                Style::default()
                    .fg(d::CHROME)
                    .bg(d::PURPLE)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(palette[field.color % palette.len()])
            };

            field_lines.push(Line::styled(value, style));
        }

        if field_lines.is_empty() {
            field_lines.push(Line::from("No decoded fields. Raw bytes retained."));
        }

        frame.render_widget(
            Paragraph::new(field_lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Protocol fields "),
            ),
            columns[0],
        );

        let mut hex_lines = Vec::new();

        for (row, chunk) in self
            .data
            .bytes
            .chunks(self.bytes_per_row)
            .enumerate()
            .skip(self.hex_top)
            .take(self.hex_height)
        {
            let offset = row * self.bytes_per_row;

            let mut spans = vec![Span::styled(
                format!("{offset:08x}  "),
                Style::default().fg(d::CYAN),
            )];

            let mut ascii = Vec::with_capacity(chunk.len());
            for (column, byte) in chunk.iter().enumerate() {
                let highlighted =
                    selected.is_some_and(|field| field.contains_byte(offset + column));

                let style = if self.clicked == Some(offset + column) {
                    Style::default().fg(d::CHROME).bg(d::CYAN)
                } else if highlighted {
                    Style::default()
                        .fg(d::CHROME)
                        .bg(d::YELLOW)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };

                spans.push(Span::styled(format!("{byte:02x} "), style));
                let ch = if byte.is_ascii_graphic() || *byte == b' ' {
                    char::from(*byte)
                } else {
                    '.'
                };
                ascii.push(Span::styled(ch.to_string(), style));
            }
            spans.push(Span::raw(
                " ".repeat(1 + 3 * (self.bytes_per_row - chunk.len())),
            ));
            spans.extend(ascii);

            hex_lines.push(Line::from(spans));
        }

        frame.render_widget(
            Paragraph::new(hex_lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Captured bytes | Hex + ASCII "),
            ),
            columns[1],
        );

        let warning = self.data.warning.as_deref().unwrap_or("");
        let status = if let Some(input) = &self.editor.input {
            format!("Unsigned decimal: {input}_ | Enter: edit copy | Esc: cancel")
        } else if !self.message.is_empty() {
            self.message.clone()
        } else {
            "Enter: fold | e: edit | u/r: undo/redo | d: compare | w: apply".into()
        };

        frame.render_widget(
            Paragraph::new(format!(
                "{}{}{}{}x: export | Up/Down: field | Left/Right: hex | +/-: zoom | s: SVG | p: PNG | Esc: close",
                status,
                char::from(10),
                warning,
                char::from(10),
            ))
            .block(Block::default()
                .borders(Borders::ALL)
                .title(" Controls - exports include raw bytes ")),
            regions[2],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend, buffer::Buffer};
    use rscapy_packet::analysis::dissection::DissectionField;

    fn panel() -> DissectionPanel {
        let mut data = Dissection::raw(&[0x45, 0, 0xff], String::new());
        for (name, start, length) in [("version", 0, 4), ("ihl", 4, 4), ("cross", 7, 2)] {
            data.fields.push(DissectionField {
                layer: "example".into(),
                name: name.into(),
                bit_offset: Some(start),
                bit_length: Some(length),
                color: 0,
            });
        }
        DissectionPanel::new(Ok(data))
    }
    fn draw(panel: &mut DissectionPanel, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| panel.render(frame)).unwrap();
        terminal.backend().buffer().clone()
    }
    fn click(panel: &mut DissectionPanel, x: u16, y: u16) {
        panel.mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        });
    }
    #[test]
    fn shared_byte_cycles_fields_in_both_columns() {
        let mut p = panel();
        let buf = draw(&mut p, 160, 24);
        let x = p.byte_area.x + OFFSET_WIDTH as u16;
        let y = p.byte_area.y;
        let ascii = p.byte_area.x + p.ascii_start() as u16;
        assert_eq!(buf[(ascii, y)].symbol(), "E");
        assert_eq!(buf[(ascii + 1, y)].symbol(), ".");
        assert_eq!(buf[(ascii + 2, y)].symbol(), ".");
        for (column, index) in [(x, 0), (x + 1, 1), (ascii, 2), (ascii, 0)] {
            click(&mut p, column, y);
            assert_eq!(p.selected, index);
            let buf = draw(&mut p, 160, 24);
            assert_eq!(buf[(x, y)].bg, d::CYAN);
            assert_eq!(buf[(ascii, y)].bg, d::CYAN);
        }
        let field = p.field_area;
        click(&mut p, field.x, field.y + 2);
        let buf = draw(&mut p, 160, 24);
        for column in [x, x + 3, ascii, ascii + 1] {
            assert_eq!(buf[(column, y)].bg, d::YELLOW);
        }
    }
    #[test]
    fn padding_and_unmapped_bytes_never_invent_fields() {
        let mut p = panel();
        draw(&mut p, 80, 20);
        let x = p.byte_area.x + OFFSET_WIDTH as u16;
        let y = p.byte_area.y;
        let ascii = p.byte_area.x + p.ascii_start() as u16;
        for column in [x - 1, x + 2, x + 9, ascii - 1, ascii + 3] {
            click(&mut p, column, y);
            assert_eq!(p.clicked, None);
        }
        click(&mut p, ascii + 2, y);
        assert_eq!(p.clicked, Some(2));
        assert!(p.message.contains("No mapped field"));
        let buf = draw(&mut p, 80, 20);
        assert_ne!(buf[(p.field_area.x, p.field_area.y)].symbol(), ">");
        assert_ne!(buf[(x, y)].bg, d::YELLOW);
    }
    #[test]
    fn zoom_and_resize_preserve_absolute_byte_mapping() {
        let mut p = panel();
        p.data.bytes = vec![b'A'; 65];
        draw(&mut p, 160, 22);
        p.key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        p.key(KeyEvent::new(KeyCode::Char('+'), KeyModifiers::NONE));
        draw(&mut p, 160, 22);
        assert_eq!(p.hex_top * p.bytes_per_row, 16);
        let area = p.byte_area;
        click(&mut p, area.x + OFFSET_WIDTH as u16, area.y + 1);
        assert_eq!(p.clicked, Some(24));
        draw(&mut p, 64, 14);
        assert_eq!(p.clicked, Some(24));
        assert_eq!(p.bytes_per_row, 4);
        draw(&mut p, 160, 22);
        assert_eq!(p.bytes_per_row, 8);
    }
    #[test]
    fn small_empty_views_are_safe() {
        let mut p = DissectionPanel::new(Err("empty".into()));
        for size in [(1, 1), (12, 4), (48, 12), (80, 20)] {
            draw(&mut p, size.0, size.1);
            click(&mut p, 0, 0);
            p.key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
            assert!(p.clicked.is_none());
        }
    }
}
