use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Clear, Paragraph},
};

use crate::dracula;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Editor,
    Console,
    History,
    Help,
    Capture,
    Inspector,
    Hex,
    ResetLayout,
    ToggleTree,
    ToggleColors,
    CancelCapture,
}

impl Command {
    pub const ALL: [Self; 11] = [
        Self::Editor,
        Self::Console,
        Self::History,
        Self::Help,
        Self::Capture,
        Self::Inspector,
        Self::Hex,
        Self::ResetLayout,
        Self::ToggleTree,
        Self::ToggleColors,
        Self::CancelCapture,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Editor => "Focus script editor",
            Self::Console => "Open console",
            Self::History => "Open command history",
            Self::Help => "Browse API help",
            Self::Capture => "Open capture collection",
            Self::Inspector => "Focus packet inspector",
            Self::Hex => "Focus hex glance",
            Self::ResetLayout => "Restore default layout",
            Self::ToggleTree => "Toggle protocol tree",
            Self::ToggleColors => "Toggle protocol hex colors",
            Self::CancelCapture => "Cancel background capture",
        }
    }
}

pub fn search_commands(query: &str) -> Vec<Command> {
    let query = query.to_ascii_lowercase();

    Command::ALL
        .into_iter()
        .filter(|command| command.label().to_ascii_lowercase().contains(&query))
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct ChoicePopup {
    pub query: String,
    pub items: Vec<String>,
    pub selected: usize,
}

impl ChoicePopup {
    pub fn replace_items(&mut self, items: Vec<String>) {
        self.items = items;
        self.selected = 0;
    }

    pub fn move_selection(&mut self, delta: isize) {
        self.selected = self
            .selected
            .saturating_add_signed(delta)
            .min(self.items.len().saturating_sub(1));
    }

    pub fn selected_item(&self) -> Option<&str> {
        self.items.get(self.selected).map(String::as_str)
    }

    pub fn push_query(&mut self, c: char) {
        if self.query.len() < 128 && !c.is_control() {
            self.query.push(c);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolRange {
    pub offset: usize,
    pub length: usize,
}

pub fn byte_layer(ranges: &[ProtocolRange], offset: usize) -> Option<usize> {
    ranges
        .iter()
        .position(|range| offset >= range.offset && offset - range.offset < range.length)
}

pub fn layer_color(index: Option<usize>) -> Color {
    const COLORS: [Color; 6] = [
        dracula::PURPLE,
        dracula::CYAN,
        dracula::GREEN,
        dracula::PINK,
        dracula::ORANGE,
        dracula::YELLOW,
    ];

    index.map_or(dracula::FOREGROUND, |index| COLORS[index % COLORS.len()])
}

pub fn colored_hex(line: &str, ranges: &[ProtocolRange]) -> Line<'static> {
    let Some((offset, rest)) = line.split_once("  ") else {
        return Line::raw(line.to_owned());
    };

    let Ok(start) = usize::from_str_radix(offset, 16) else {
        return Line::raw(line.to_owned());
    };

    let (hex, ascii) = rest
        .split_once("|")
        .map_or((rest, None), |(hex, ascii)| (hex, Some(ascii)));

    let mut spans = vec![
        Span::styled(offset.to_owned(), Style::default().fg(dracula::COMMENT)),
        Span::raw("  "),
    ];

    let mut index = 0usize;

    for token in hex.split_inclusive(char::from(32)) {
        let value = token.trim();

        let color = if value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let color = layer_color(byte_layer(ranges, start.saturating_add(index)));

            index += 1;

            color
        } else {
            dracula::FOREGROUND
        };

        spans.push(Span::styled(token.to_owned(), Style::default().fg(color)));
    }

    if let Some(ascii) = ascii {
        spans.push(Span::styled(
            format!("|{ascii}"),
            Style::default().fg(dracula::YELLOW),
        ));
    }

    Line::from(spans)
}

pub fn popup_area(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);

    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

pub fn render_popup(frame: &mut Frame, title: &'static str, popup: &ChoicePopup) {
    let area = popup_area(frame.area(), 72, 16);

    if area.width < 4 || area.height < 4 {
        return;
    }

    frame.render_widget(Clear, area);

    let block = dracula::panel(title, dracula::PURPLE);

    let inner = block.inner(area);

    frame.render_widget(block, area);

    let mut lines = vec![
        Line::styled(
            format!("> {}", popup.query),
            Style::default().fg(dracula::CYAN),
        ),
        Line::raw(""),
    ];

    let available = usize::from(inner.height.saturating_sub(3));

    let start = popup.selected.saturating_sub(available.saturating_sub(1));

    for (index, item) in popup.items.iter().enumerate().skip(start).take(available) {
        let style = if index == popup.selected {
            Style::default()
                .fg(dracula::CHROME)
                .bg(dracula::PURPLE)
                .add_modifier(Modifier::BOLD)
        } else {
            dracula::surface()
        };

        lines.push(Line::styled(format!(" {item} "), style));
    }

    lines.push(Line::styled(
        "Up/Down: select | Enter: accept | Esc: close",
        Style::default().fg(dracula::CYAN),
    ));

    frame.render_widget(Paragraph::new(lines).style(dracula::surface()), inner);
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn command_search_is_case_insensitive() {
        assert_eq!(
            search_commands("CAPTURE"),
            vec![Command::Capture, Command::CancelCapture,]
        );
    }

    #[test]
    fn unknown_command_returns_no_matches() {
        assert!(search_commands("not-a-command").is_empty());
    }

    #[test]
    fn selection_is_bounded() {
        let mut popup = ChoicePopup::default();

        popup.replace_items(vec!["a".into(), "b".into()]);

        popup.move_selection(100);

        assert_eq!(popup.selected_item(), Some("b"));

        popup.move_selection(-100);

        assert_eq!(popup.selected_item(), Some("a"));
    }

    #[test]
    fn empty_selection_is_safe() {
        let mut popup = ChoicePopup::default();

        popup.move_selection(1);

        assert!(popup.selected_item().is_none());
    }

    #[test]
    fn protocol_offsets_are_half_open() {
        let ranges = [
            ProtocolRange {
                offset: 0,
                length: 20,
            },
            ProtocolRange {
                offset: 20,
                length: 8,
            },
        ];

        assert_eq!(byte_layer(&ranges, 19), Some(0));
        assert_eq!(byte_layer(&ranges, 20), Some(1));
        assert_eq!(byte_layer(&ranges, 27), Some(1));
        assert_eq!(byte_layer(&ranges, 28), None);
    }

    #[test]
    fn range_arithmetic_does_not_overflow() {
        let ranges = [ProtocolRange {
            offset: usize::MAX,
            length: 10,
        }];

        assert_eq!(byte_layer(&ranges, usize::MAX), Some(0));
    }

    #[test]
    fn protocol_hex_preserves_text() {
        let ranges = [
            ProtocolRange {
                offset: 0,
                length: 1,
            },
            ProtocolRange {
                offset: 1,
                length: 1,
            },
        ];

        let text = "00000000  45 00  |E.|";

        let line = colored_hex(text, &ranges);

        let result = line
            .spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect::<String>();

        assert_eq!(result, text);

        assert!(
            line.spans
                .iter()
                .any(|span| { span.style.fg == Some(dracula::PURPLE) })
        );

        assert!(
            line.spans
                .iter()
                .any(|span| { span.style.fg == Some(dracula::CYAN) })
        );
    }

    #[test]
    fn popup_fits_small_terminal() {
        let area = Rect::new(0, 0, 20, 8);

        assert_eq!(popup_area(area, 72, 16), area,);
    }

    #[test]
    fn popup_is_centered() {
        assert_eq!(
            popup_area(Rect::new(0, 0, 100, 30), 60, 10,),
            Rect::new(20, 10, 60, 10)
        );
    }
}
