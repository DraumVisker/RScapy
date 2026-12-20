use ratatui::{
    style::{Color, Modifier, Style},
    widgets::{Block, BorderType, Borders},
};

use tui_textarea::TextArea;

pub const BACKGROUND: Color = Color::Rgb(40, 42, 54);
pub const SURFACE: Color = Color::Rgb(33, 34, 44);
pub const CHROME: Color = Color::Rgb(29, 30, 39);
pub const BORDER: Color = Color::Rgb(68, 71, 90);
pub const CURRENT_LINE: Color = Color::Rgb(68, 71, 90);
pub const FOREGROUND: Color = Color::Rgb(248, 248, 242);
pub const COMMENT: Color = Color::Rgb(98, 114, 164);
pub const CYAN: Color = Color::Rgb(139, 233, 253);
pub const GREEN: Color = Color::Rgb(80, 250, 123);
pub const ORANGE: Color = Color::Rgb(255, 184, 108);
pub const PINK: Color = Color::Rgb(255, 121, 198);
pub const PURPLE: Color = Color::Rgb(189, 147, 249);
pub const RED: Color = Color::Rgb(255, 85, 85);
pub const YELLOW: Color = Color::Rgb(241, 250, 140);

pub fn base() -> Style {
    Style::default().fg(FOREGROUND).bg(BACKGROUND)
}

pub fn panel(title: &'static str, color: Color) -> Block<'static> {
    Block::default()
        .title(title)
        .title_style(Style::default().fg(FOREGROUND))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(color).bg(SURFACE))
        .style(surface())
}

pub fn editor_style(editor: &mut TextArea<'static>) {
    editor.set_style(surface());

    editor.set_line_number_style(Style::default().fg(COMMENT).bg(SURFACE));

    editor.set_cursor_line_style(Style::default().bg(CURRENT_LINE));

    editor.set_cursor_style(Style::default().fg(BACKGROUND).bg(PURPLE));
}

pub fn status_color(armed: bool, failed: bool) -> Color {
    if failed {
        RED
    } else if armed {
        ORANGE
    } else {
        GREEN
    }
}

pub fn title_style() -> Style {
    base().fg(PURPLE).add_modifier(Modifier::BOLD)
}

pub fn surface() -> Style {
    Style::default().fg(FOREGROUND).bg(SURFACE)
}

pub fn chrome() -> Style {
    Style::default().fg(FOREGROUND).bg(CHROME)
}

pub fn muted() -> Style {
    Style::default().fg(COMMENT).bg(SURFACE)
}
