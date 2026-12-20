use std::io;

use crossterm::event::{DisableMouseCapture, EnableMouseCapture, MouseEventKind};

use ratatui::layout::Rect;

use crate::scroll_engine::{self, ScrollState};

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    widgets::Block,
};

use crate::dracula;
use crate::professional_ui::{self, Navigation, TabRegion};
use tui_textarea::TextArea;

use rscapy_script::interactive_runtime::{InteractiveRuntime, MAX_SOURCE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Editor,
    Console,
    History,
    Help,
    Capture,
}

pub struct UnifiedApp {
    runtime: InteractiveRuntime,
    editor: TextArea<'static>,
    output: String,
    view: View,
    scrolls: [ScrollState; 6],
    focus: usize,
    panels: [Rect; 4],
    navigation: Vec<TabRegion>,
    history_index: Option<usize>,
    draft: Option<String>,
    status: String,
}

impl Default for UnifiedApp {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedApp {
    pub fn new() -> Self {
        let mut editor = TextArea::default();
        dracula::editor_style(&mut editor);

        Self {
            runtime: InteractiveRuntime::new(),
            editor,
            output: String::new(),
            view: View::Editor,
            scrolls: [ScrollState::default(); 6],
            focus: 0,
            panels: [Rect::default(); 4],
            navigation: Vec::new(),
            history_index: None,
            draft: None,
            status: "Offline runtime ready".into(),
        }
    }

    pub fn source(&self) -> String {
        self.editor.lines().join(&char::from(10).to_string())
    }

    pub fn replace_source(&mut self, source: &str) {
        self.editor = TextArea::new(source.split(char::from(10)).map(str::to_string).collect());
        dracula::editor_style(&mut self.editor);
    }

    pub fn execute(&mut self) {
        let source = self.source();
        let previous = self.inspection_target();

        let result = self.runtime.submit(&source);
        if previous != self.inspection_target() {
            self.scrolls[3].start();
            self.scrolls[4].start();
        }

        self.output = result.output;

        self.status = if result.success {
            "Execution completed".into()
        } else {
            "Execution failed".into()
        };

        self.history_index = None;
        self.draft = None;
        self.scrolls[0].start();
    }

    pub fn output(&self) -> &str {
        &self.output
    }

    pub fn previous_history(&mut self) {
        let count = self.runtime.history().len();

        if count == 0 {
            return;
        }

        let position = match self.history_index {
            Some(index) => index.saturating_sub(1),

            None => {
                self.draft = Some(self.source());
                count - 1
            }
        };

        let source = self.runtime.history()[position].source.clone();

        self.replace_source(&source);

        self.history_index = Some(position);
    }

    pub fn next_history(&mut self) {
        if let Some(position) = self.history_index {
            if position + 1 < self.runtime.history().len() {
                let source = self.runtime.history()[position + 1].source.clone();

                self.replace_source(&source);

                self.history_index = Some(position + 1);
            } else {
                if let Some(draft) = self.draft.take() {
                    self.replace_source(&draft);
                }

                self.history_index = None;
            }
        }
    }

    fn completion(&mut self) {
        let (row, column) = self.editor.cursor();

        let prefix: String = self.editor.lines()[row].chars().take(column).collect();

        let token = prefix
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != char::from(95))
            .next()
            .unwrap_or_default();

        let candidates = self.runtime.complete(token);

        if candidates.len() == 1 && !token.is_empty() {
            let suffix = &candidates[0][token.len()..];

            self.editor.insert_str(suffix);

            self.status = format!("Completed {}", candidates[0]);
        } else {
            self.status = format!("Completions: {}", candidates.join(", "));
        }
    }

    fn history_text(&self) -> String {
        self.runtime
            .history()
            .iter()
            .enumerate()
            .map(|(index, item)| {
                format!(
                    "{} [{}] {}",
                    index,
                    if item.success { "OK" } else { "ERROR" },
                    item.source,
                )
            })
            .collect::<Vec<_>>()
            .join(&char::from(10).to_string())
    }

    pub fn inspection_target(&self) -> String {
        self.runtime.inspection_target()
    }

    pub fn inspector(&self) -> String {
        self.runtime
            .inspect(&self.inspection_target())
            .unwrap_or_else(|error| error)
    }

    pub fn hex(&self) -> String {
        self.runtime
            .hex(&self.inspection_target())
            .unwrap_or_else(|error| error)
    }

    fn output_slot(&self) -> usize {
        match self.view {
            View::Editor | View::Console => 0,
            View::History => 1,
            View::Help => 2,
            View::Capture => 5,
        }
    }

    fn scroll_slot(&self) -> usize {
        match self.focus {
            1 => self.output_slot(),
            2 => 3,
            3 => 4,
            _ => self.output_slot(),
        }
    }

    fn scroll_focused(&mut self, rows: i16, columns: i16) {
        if self.focus == 0 {
            self.editor.scroll((rows, columns));
        } else {
            let slot = self.scroll_slot();

            self.scrolls[slot].shift(rows, columns);
        }
    }

    fn focus_name(&self) -> &'static str {
        match self.focus {
            0 => "Editor",
            1 => "Output",
            2 => "Inspector",
            3 => "Hex",
            _ => "Editor",
        }
    }

    fn active_navigation(&self) -> Navigation {
        match self.view {
            View::Editor => Navigation::Editor,
            View::Console => Navigation::Console,
            View::History => Navigation::History,
            View::Help => Navigation::Help,
            View::Capture => Navigation::Capture,
        }
    }

    fn select_navigation(&mut self, navigation: Navigation) {
        match navigation {
            Navigation::Editor => {
                self.view = View::Editor;
                self.focus = 0;
            }

            Navigation::Console => {
                self.view = View::Console;
                self.focus = 1;
            }

            Navigation::History => {
                self.view = View::History;
                self.focus = 1;
            }

            Navigation::Help => {
                self.view = View::Help;
                self.focus = 1;
            }

            Navigation::Capture => {
                self.view = View::Capture;
                self.focus = 1;
            }
        }
    }

    fn selected_output(&self) -> String {
        match self.view {
            View::Editor | View::Console => self.output.clone(),

            View::History => self.history_text(),

            View::Help => self.runtime.api_help(),
            View::Capture => self.runtime.capture_summary(),
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();

        let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
    }
}

pub fn launch() -> Result<(), String> {
    enable_raw_mode().map_err(|error| error.to_string())?;

    let _guard = TerminalGuard;

    execute!(io::stdout(), EnterAlternateScreen, EnableMouseCapture)
        .map_err(|error| error.to_string())?;

    let backend = CrosstermBackend::new(io::stdout());

    let mut terminal = Terminal::new(backend).map_err(|error| error.to_string())?;

    let mut app = UnifiedApp::new();

    loop {
        terminal
            .draw(|frame| {
                let area = frame.area();

                frame.render_widget(Block::default().style(dracula::base()), area);

                let sections = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(1),
                        Constraint::Length(2),
                        Constraint::Min(6),
                        Constraint::Length(1),
                        Constraint::Length(1),
                    ])
                    .split(area);

                professional_ui::render_header(
                    frame,
                    sections[0],
                    app.runtime.network_armed(),
                    env!("CARGO_PKG_VERSION"),
                    &app.inspection_target(),
                );

                app.navigation = professional_ui::render_navigation(
                    frame,
                    sections[1],
                    app.active_navigation(),
                    true,
                );

                let body = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
                    .split(sections[2]);

                let left = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
                    .split(body[0]);

                let right = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
                    .split(body[1]);

                app.editor.set_block(dracula::panel(
                    " Script Editor ",
                    if app.focus == 0 {
                        dracula::PURPLE
                    } else {
                        dracula::BORDER
                    },
                ));

                frame.render_widget(&app.editor, left[0]);

                let editor_area = app
                    .editor
                    .block()
                    .map_or(left[0], |block| block.inner(left[0]));

                crate::syntax::highlight_editor(
                    frame.buffer_mut(),
                    editor_area,
                    app.editor.lines(),
                );

                app.panels = [left[0], left[1], right[0], right[1]];

                scroll_engine::editor_scrollbar(frame, left[0], app.editor.lines().len());

                let output = app.selected_output();

                let slot = app.output_slot();

                let output_title = match app.view {
                    View::Editor | View::Console => " Console ",
                    View::History => " History ",
                    View::Help => " API Help ",
                    View::Capture => " Capture Collection ",
                };

                scroll_engine::render_panel(
                    frame,
                    left[1],
                    output_title,
                    &output,
                    &mut app.scrolls[slot],
                    scroll_engine::PanelStyle {
                        focused: app.focus == 1,
                        normal: dracula::PINK,
                        highlight_source: app.view == View::History,
                    },
                );

                let inspector = app.inspector();

                scroll_engine::render_panel(
                    frame,
                    right[0],
                    " Packet Inspector ",
                    &inspector,
                    &mut app.scrolls[3],
                    scroll_engine::PanelStyle {
                        focused: app.focus == 2,
                        normal: dracula::CYAN,
                        highlight_source: false,
                    },
                );

                let hex = app.hex();

                scroll_engine::render_panel(
                    frame,
                    right[1],
                    " Hex Glance ",
                    &hex,
                    &mut app.scrolls[4],
                    scroll_engine::PanelStyle {
                        focused: app.focus == 3,
                        normal: dracula::GREEN,
                        highlight_source: false,
                    },
                );

                professional_ui::render_status(
                    frame,
                    sections[3],
                    &app.status,
                    app.focus_name(),
                    app.runtime.network_armed(),
                );

                professional_ui::render_shortcuts(frame, sections[4], true);
            })
            .map_err(|error| error.to_string())?;

        let input = event::read().map_err(|error| error.to_string())?;

        if let Event::Mouse(mouse) = &input {
            if matches!(
                mouse.kind,
                MouseEventKind::Down(crossterm::event::MouseButton::Left)
            ) && let Some(navigation) =
                professional_ui::navigation_at(&app.navigation, mouse.column, mouse.row)
            {
                app.select_navigation(navigation);
                continue;
            }
            let target = app
                .panels
                .iter()
                .position(|area| scroll_engine::contains(*area, mouse.column, mouse.row));

            if let Some(panel) = target {
                match mouse.kind {
                    MouseEventKind::Down(_) => {
                        app.focus = panel;
                    }

                    MouseEventKind::ScrollUp => {
                        let previous = app.focus;
                        app.focus = panel;

                        if mouse.modifiers.contains(KeyModifiers::SHIFT) {
                            app.scroll_focused(0, -6);
                        } else {
                            app.scroll_focused(-3, 0);
                        }

                        app.focus = previous;
                    }

                    MouseEventKind::ScrollDown => {
                        let previous = app.focus;
                        app.focus = panel;

                        if mouse.modifiers.contains(KeyModifiers::SHIFT) {
                            app.scroll_focused(0, 6);
                        } else {
                            app.scroll_focused(3, 0);
                        }

                        app.focus = previous;
                    }

                    MouseEventKind::ScrollLeft => {
                        let previous = app.focus;
                        app.focus = panel;
                        app.scroll_focused(0, -6);
                        app.focus = previous;
                    }

                    MouseEventKind::ScrollRight => {
                        let previous = app.focus;
                        app.focus = panel;
                        app.scroll_focused(0, 6);
                        app.focus = previous;
                    }

                    _ => {}
                }
            }

            continue;
        }

        if let Event::Key(key) = input {
            if key.kind != KeyEventKind::Press {
                continue;
            }

            match key.code {
                KeyCode::F(1) => {
                    app.view = View::Editor;
                    app.focus = 0;
                }

                KeyCode::F(2) => {
                    app.view = View::Console;
                    app.focus = 1;
                }

                KeyCode::F(3) => {
                    app.view = View::History;
                    app.focus = 1;
                }

                KeyCode::F(4) => {
                    app.view = View::Help;
                    app.focus = 1;
                }

                KeyCode::F(5) => {
                    app.execute();
                }

                KeyCode::F(6) => {
                    app.focus = 2;
                }

                KeyCode::F(7) => {
                    app.focus = 3;
                }

                KeyCode::Tab if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.focus = (app.focus + 1) % 4;
                }

                KeyCode::F(8) | KeyCode::Tab => {
                    app.completion();
                }

                KeyCode::F(9) => {
                    app.output.clear();
                }

                KeyCode::F(10) => break,

                KeyCode::F(11) => {
                    app.view = View::Capture;
                    app.focus = 1;
                }

                KeyCode::F(12) => {
                    if app.runtime.network_armed() {
                        app.runtime.revoke_network();

                        app.status = "Live transmission disabled".into();
                    } else {
                        app.runtime.arm_network();

                        app.status = "LIVE: one send/sendp/sniff call armed".into();
                    }
                }

                KeyCode::PageUp => {
                    let step = app.panels[app.focus]
                        .height
                        .saturating_sub(3)
                        .clamp(1, 32767) as i16;

                    app.scroll_focused(-step, 0);
                }

                KeyCode::PageDown => {
                    let step = app.panels[app.focus]
                        .height
                        .saturating_sub(3)
                        .clamp(1, 32767) as i16;

                    app.scroll_focused(step, 0);
                }

                KeyCode::Left if key.modifiers.contains(KeyModifiers::ALT) => {
                    app.scroll_focused(0, -8);
                }

                KeyCode::Right if key.modifiers.contains(KeyModifiers::ALT) => {
                    app.scroll_focused(0, 8);
                }

                KeyCode::Up if key.modifiers.contains(KeyModifiers::ALT) => {
                    app.previous_history();
                }

                KeyCode::Down if key.modifiers.contains(KeyModifiers::ALT) => {
                    app.next_history();
                }

                KeyCode::Char(c)
                    if c == char::from(99) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.status = "Use F10 to exit".into();
                }

                KeyCode::Up if app.focus != 0 => {
                    app.scroll_focused(-1, 0);
                }

                KeyCode::Down if app.focus != 0 => {
                    app.scroll_focused(1, 0);
                }

                KeyCode::Left if app.focus != 0 => {
                    app.scroll_focused(0, -1);
                }

                KeyCode::Right if app.focus != 0 => {
                    app.scroll_focused(0, 1);
                }

                KeyCode::Home if app.focus != 0 => {
                    let slot = app.scroll_slot();

                    app.scrolls[slot].start();
                }

                KeyCode::End if app.focus != 0 => {
                    let slot = app.scroll_slot();

                    app.scrolls[slot].end();
                }

                _ => {
                    if app.focus != 0 {
                        continue;
                    }

                    if app.source().len() < MAX_SOURCE {
                        app.editor.input(key);
                    } else {
                        app.status = "Editor size limit reached".into();
                    }
                }
            }
        }
    }

    terminal.show_cursor().map_err(|error| error.to_string())?;

    Ok(())
}
