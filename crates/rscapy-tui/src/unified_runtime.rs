use std::io;

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    widgets::{Block, Paragraph, Wrap},
};

use crate::dracula;
use tui_textarea::TextArea;

use rscapy_script::interactive_runtime::{InteractiveRuntime, MAX_SOURCE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Editor,
    Console,
    History,
    Help,
    Inspector,
    Hex,
}

impl View {
    fn name(self) -> &'static str {
        match self {
            Self::Editor => "Editor",
            Self::Console => "Console",
            Self::History => "History",
            Self::Help => "API Help",
            Self::Inspector => "Inspector",
            Self::Hex => "Hex",
        }
    }
}

pub struct UnifiedApp {
    runtime: InteractiveRuntime,
    editor: TextArea<'static>,
    output: String,
    view: View,
    variable: String,
    scroll: u16,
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
            variable: "pkt".into(),
            scroll: 0,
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

        let result = self.runtime.submit(&source);

        self.output = result.output;

        self.status = if result.success {
            "Execution completed".into()
        } else {
            "Execution failed".into()
        };

        self.history_index = None;
        self.draft = None;
        self.scroll = 0;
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

    fn inspector(&self) -> String {
        self.runtime
            .inspect(&self.variable)
            .unwrap_or_else(|error| error)
    }

    fn hex(&self) -> String {
        self.runtime
            .hex(&self.variable)
            .unwrap_or_else(|error| error)
    }

    fn selected_output(&self) -> String {
        match self.view {
            View::Editor | View::Console => self.output.clone(),

            View::History => self.history_text(),

            View::Help => self.runtime.api_help(),

            View::Inspector => self.inspector(),

            View::Hex => self.hex(),
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();

        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub fn launch() -> Result<(), String> {
    enable_raw_mode().map_err(|error| error.to_string())?;

    let _guard = TerminalGuard;

    execute!(io::stdout(), EnterAlternateScreen).map_err(|error| error.to_string())?;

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
                        Constraint::Length(3),
                        Constraint::Min(6),
                        Constraint::Length(3),
                    ])
                    .split(area);

                let header = Paragraph::new(format!(
                    "RSCAPY | Dracula | {} | {} | {}",
                    app.view.name(),
                    if app.runtime.network_armed() {
                        "LIVE ARMED"
                    } else {
                        "OFFLINE"
                    },
                    env!("CARGO_PKG_VERSION")
                ))
                .style(dracula::title_style())
                .block(dracula::panel(" RScapy ", dracula::PURPLE));

                frame.render_widget(header, sections[0]);

                let body = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
                    .split(sections[1]);

                let left = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                    .split(body[0]);

                let right = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
                    .split(body[1]);

                app.editor.set_block(dracula::panel(
                    " Script Editor ",
                    if app.view == View::Editor {
                        dracula::PURPLE
                    } else {
                        dracula::COMMENT
                    },
                ));

                frame.render_widget(&app.editor, left[0]);

                let output = Paragraph::new(app.selected_output())
                    .style(dracula::base())
                    .block(dracula::panel(app.view.name(), dracula::PINK))
                    .wrap(Wrap { trim: false })
                    .scroll((app.scroll, 0));

                frame.render_widget(output, left[1]);

                let inspector = Paragraph::new(app.inspector())
                    .style(dracula::base())
                    .block(dracula::panel(" Packet Inspector: pkt ", dracula::CYAN))
                    .wrap(Wrap { trim: false });

                frame.render_widget(inspector, right[0]);

                let hex = Paragraph::new(app.hex())
                    .style(dracula::base().fg(dracula::CYAN))
                    .block(dracula::panel(" Hex Glance ", dracula::GREEN))
                    .wrap(Wrap { trim: false });

                frame.render_widget(hex, right[1]);

                let footer =
                    Paragraph::new(format!("{} | F5 Run | F10 Exit | F12 Network", app.status))
                        .style(dracula::base().fg(dracula::status_color(
                            app.runtime.network_armed(),
                            app.status.contains("failed"),
                        )))
                        .block(dracula::panel(
                            " F1 Editor F2 Console F3 History F4 Help ",
                            dracula::PURPLE,
                        ))
                        .wrap(Wrap { trim: false });

                frame.render_widget(footer, sections[2]);
            })
            .map_err(|error| error.to_string())?;

        let input = event::read().map_err(|error| error.to_string())?;

        if let Event::Key(key) = input {
            if key.kind != KeyEventKind::Press {
                continue;
            }

            match key.code {
                KeyCode::F(1) => {
                    app.view = View::Editor;
                    app.scroll = 0;
                }

                KeyCode::F(2) => {
                    app.view = View::Console;
                    app.scroll = 0;
                }

                KeyCode::F(3) => {
                    app.view = View::History;
                    app.scroll = 0;
                }

                KeyCode::F(4) => {
                    app.view = View::Help;
                    app.scroll = 0;
                }

                KeyCode::F(5) => {
                    app.execute();
                }

                KeyCode::F(6) => {
                    app.view = View::Inspector;
                    app.scroll = 0;
                }

                KeyCode::F(7) => {
                    app.view = View::Hex;
                    app.scroll = 0;
                }

                KeyCode::F(8) | KeyCode::Tab => {
                    app.completion();
                }

                KeyCode::F(9) => {
                    app.output.clear();
                }

                KeyCode::F(10) => break,

                KeyCode::F(12) => {
                    if app.runtime.network_armed() {
                        app.runtime.revoke_network();

                        app.status = "Live transmission disabled".into();
                    } else {
                        app.runtime.arm_network();

                        app.status = "LIVE: one sendp call armed for next run".into();
                    }
                }

                KeyCode::PageUp => {
                    app.scroll = app.scroll.saturating_sub(8);
                }

                KeyCode::PageDown => {
                    app.scroll = app.scroll.saturating_add(8);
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

                _ => {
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
