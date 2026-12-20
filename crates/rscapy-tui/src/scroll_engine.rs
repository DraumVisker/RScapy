use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Style},
    text::{Line, Text},
    widgets::{Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState},
};

use crate::{dracula, syntax};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrollState {
    pub row: usize,
    pub column: usize,
    max_row: usize,
    max_column: usize,
}

impl ScrollState {
    pub fn update_limits(&mut self, rows: usize, columns: usize, area: Rect) {
        self.max_row = rows.saturating_sub(usize::from(area.height));

        self.max_column = columns.saturating_sub(usize::from(area.width));

        self.row = self.row.min(self.max_row);
        self.column = self.column.min(self.max_column);
    }

    pub fn shift(&mut self, rows: i16, columns: i16) {
        self.row = self
            .row
            .saturating_add_signed(isize::from(rows))
            .min(self.max_row);

        self.column = self
            .column
            .saturating_add_signed(isize::from(columns))
            .min(self.max_column);
    }

    pub fn seek_vertical(&mut self, position: u16, extent: u16) {
        let extent = usize::from(extent.max(1));

        let position = usize::from(position).min(extent);

        self.row = self.max_row.saturating_mul(position) / extent;
    }

    pub fn seek_horizontal(&mut self, position: u16, extent: u16) {
        let extent = usize::from(extent.max(1));

        let position = usize::from(position).min(extent);

        self.column = self.max_column.saturating_mul(position) / extent;
    }

    pub fn start(&mut self) {
        self.row = 0;
        self.column = 0;
    }

    pub fn end(&mut self) {
        self.row = self.max_row;
    }
}

pub fn contains(area: Rect, x: u16, y: u16) -> bool {
    x >= area.x && x < area.right() && y >= area.y && y < area.bottom()
}

pub fn border_color(focused: bool, normal: Color) -> Color {
    if focused { normal } else { dracula::BORDER }
}

#[derive(Debug, Clone, Copy)]
pub struct PanelStyle {
    pub focused: bool,
    pub normal: Color,
    pub highlight_source: bool,
}

pub fn render_panel(
    frame: &mut Frame,
    area: Rect,
    title: &'static str,
    content: &str,
    state: &mut ScrollState,
    style: PanelStyle,
) {
    render_panel_with_ranges(frame, area, title, content, state, style, &[]);
}

#[allow(clippy::too_many_arguments)]
pub fn render_panel_with_ranges(
    frame: &mut Frame,
    area: Rect,
    title: &'static str,
    content: &str,
    state: &mut ScrollState,
    style: PanelStyle,
    ranges: &[crate::advanced_workspace::ProtocolRange],
) {
    let block = dracula::panel(title, border_color(style.focused, style.normal));

    let inner = block.inner(area);

    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let lines = content
        .lines()
        .map(|line| {
            if style.highlight_source {
                syntax::styled_line(line)
            } else if title.contains("Inspector") {
                crate::professional_ui::inspector_line(line)
            } else if title.contains("Hex Glance") {
                if ranges.is_empty() {
                    crate::professional_ui::hex_line(line)
                } else {
                    crate::advanced_workspace::colored_hex(line, ranges)
                }
            } else {
                Line::styled(
                    line.to_owned(),
                    Style::default().fg(syntax::console_color(line)),
                )
            }
        })
        .collect::<Vec<_>>();

    let rows = lines.len();

    let columns = lines.iter().map(Line::width).max().unwrap_or(0);

    state.update_limits(rows, columns, inner);

    let visible = lines
        .into_iter()
        .skip(state.row)
        .take(usize::from(inner.height))
        .collect::<Vec<_>>();

    let paragraph = Paragraph::new(Text::from(visible))
        .style(dracula::surface())
        .scroll((0, state.column.min(usize::from(u16::MAX)) as u16));

    frame.render_widget(paragraph, inner);

    if rows > usize::from(inner.height) && area.height > 2 {
        let mut scrollbar_state = ScrollbarState::new(rows)
            .position(state.row)
            .viewport_content_length(usize::from(inner.height));

        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(dracula::PURPLE))
            .track_style(Style::default().fg(dracula::COMMENT));

        frame.render_stateful_widget(
            scrollbar,
            Rect::new(area.x, inner.y, area.width, inner.height),
            &mut scrollbar_state,
        );
    }

    if columns > usize::from(inner.width) && area.width > 2 {
        let mut scrollbar_state = ScrollbarState::new(columns)
            .position(state.column)
            .viewport_content_length(usize::from(inner.width));

        let scrollbar = Scrollbar::new(ScrollbarOrientation::HorizontalBottom)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(dracula::CYAN))
            .track_style(Style::default().fg(dracula::COMMENT));

        frame.render_stateful_widget(
            scrollbar,
            Rect::new(inner.x, area.y, inner.width, area.height),
            &mut scrollbar_state,
        );
    }
}

pub fn editor_scrollbar(frame: &mut Frame, area: Rect, rows: usize) {
    let height = area.height.saturating_sub(2);

    if height == 0 || area.width < 4 || rows <= usize::from(height) {
        return;
    }

    let gutter = rows.max(1).to_string().len() + 2;

    let Ok(gutter) = u16::try_from(gutter) else {
        return;
    };

    let mut number = String::new();

    let buffer = frame.buffer_mut();

    for x in area.x + 1..area.x + 1 + gutter.min(area.width.saturating_sub(2)) {
        if let Some(cell) = buffer.cell((x, area.y + 1)) {
            number.push_str(cell.symbol());
        }
    }

    let Ok(first) = number.trim().parse::<usize>() else {
        return;
    };

    let mut state = ScrollbarState::new(rows)
        .position(first.saturating_sub(1))
        .viewport_content_length(usize::from(height));

    frame.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(dracula::PURPLE)),
        Rect::new(area.x, area.y + 1, area.width, height),
        &mut state,
    );
}
