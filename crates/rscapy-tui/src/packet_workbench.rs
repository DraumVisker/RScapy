use std::{io, time::Duration};

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Style},
    widgets::{Block, Borders, Paragraph, Wrap},
};

use rscapy_packet::standard::interactive::{Workbench, complete};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();

        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Packet,
    Inspector,
    History,
}

struct App {
    workbench: Workbench,
    input: String,
    output: String,
    inspector: String,
    view: View,
    history_index: Option<usize>,
    draft: String,
    scroll: u16,
    quit: bool,
}

impl App {
    fn new() -> Self {
        Self {
            workbench: Workbench::default(),
            input: String::new(),
            output: "Use help to list commands".into(),
            inspector: "No packet loaded".into(),
            view: View::Packet,
            history_index: None,
            draft: String::new(),
            scroll: 0,
            quit: false,
        }
    }

    fn refresh(&mut self) {
        self.inspector = self
            .workbench
            .inspect()
            .unwrap_or_else(|error| format!("Inspection: {error}"));
    }

    fn submit(&mut self) {
        let command = std::mem::take(&mut self.input);

        if command.trim().is_empty() {
            return;
        }

        if command.trim() == "quit" {
            self.quit = true;
            return;
        }

        self.output = self
            .workbench
            .execute(&command)
            .unwrap_or_else(|error| format!("ERROR: {error}"));

        self.history_index = None;
        self.draft.clear();
        self.scroll = 0;

        self.refresh();
    }

    fn history_up(&mut self) {
        let history = self.workbench.history();

        if history.is_empty() {
            return;
        }

        let index = match self.history_index {
            Some(index) => index.saturating_sub(1),

            None => {
                self.draft = self.input.clone();

                history.len() - 1
            }
        };

        self.history_index = Some(index);
        self.input = history[index].clone();
    }

    fn history_down(&mut self) {
        if let Some(index) = self.history_index {
            let history = self.workbench.history();

            if index + 1 < history.len() {
                self.history_index = Some(index + 1);

                self.input = history[index + 1].clone();
            } else {
                self.history_index = None;

                self.input = self.draft.clone();
            }
        }
    }

    fn autocomplete(&mut self) {
        if self.input.contains(char::from(32)) {
            return;
        }

        let matches = complete(&self.input);

        if matches.len() == 1 {
            self.input = matches[0].clone();
            self.input.push(char::from(32));
        } else {
            self.output = matches.join("  ");
        }
    }
}

pub fn launch(initial: Option<(&str, Vec<u8>)>) -> Result<(), String> {
    let mut app = App::new();

    if let Some((protocol, bytes)) = initial {
        app.workbench.load(protocol, bytes)?;
        app.refresh();
    }

    enable_raw_mode().map_err(|error| error.to_string())?;

    let _guard = TerminalGuard;

    let mut stdout = io::stdout();

    execute!(stdout, EnterAlternateScreen).map_err(|error| error.to_string())?;

    let backend = CrosstermBackend::new(stdout);

    let mut terminal = Terminal::new(backend).map_err(|error| error.to_string())?;

    while !app.quit {
        terminal
            .draw(|frame| {
                let area = frame.area();

                let sections = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(3),
                        Constraint::Min(6),
                        Constraint::Length(5),
                        Constraint::Length(3),
                        Constraint::Length(1),
                    ])
                    .split(area);

                let status = format!(
                    "RScapy Workbench | {} | {} bytes | {}",
                    app.workbench.protocol(),
                    app.workbench.bytes().map_or(0, |bytes| bytes.len()),
                    if app.workbench.is_modified() {
                        "MODIFIED"
                    } else {
                        "ORIGINAL"
                    }
                );

                frame.render_widget(
                    Paragraph::new(status)
                        .style(Style::default().fg(Color::Cyan))
                        .block(
                            Block::default()
                                .borders(Borders::ALL)
                                .title("F1 Packet | F2 Inspector | F3 History"),
                        ),
                    sections[0],
                );

                match app.view {
                    View::Packet => {
                        let columns = Layout::default()
                            .direction(Direction::Horizontal)
                            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                            .split(sections[1]);

                        frame.render_widget(
                            Paragraph::new(app.inspector.as_str())
                                .block(
                                    Block::default()
                                        .title("Protocol Inspector")
                                        .borders(Borders::ALL),
                                )
                                .wrap(Wrap { trim: false })
                                .scroll((app.scroll, 0)),
                            columns[0],
                        );

                        frame.render_widget(
                            Paragraph::new(app.workbench.hex())
                                .style(Style::default().fg(Color::Green))
                                .block(Block::default().title("Hex Glance").borders(Borders::ALL))
                                .scroll((app.scroll, 0)),
                            columns[1],
                        );
                    }

                    View::Inspector => {
                        frame.render_widget(
                            Paragraph::new(app.inspector.as_str())
                                .block(
                                    Block::default()
                                        .title("Full Inspector")
                                        .borders(Borders::ALL),
                                )
                                .wrap(Wrap { trim: false })
                                .scroll((app.scroll, 0)),
                            sections[1],
                        );
                    }

                    View::History => {
                        let history = app
                            .workbench
                            .history()
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(&char::from(10).to_string());

                        frame.render_widget(
                            Paragraph::new(history)
                                .block(
                                    Block::default()
                                        .title("Session History")
                                        .borders(Borders::ALL),
                                )
                                .wrap(Wrap { trim: false })
                                .scroll((app.scroll, 0)),
                            sections[1],
                        );
                    }
                }

                frame.render_widget(
                    Paragraph::new(app.output.as_str())
                        .block(
                            Block::default()
                                .title("Command Output")
                                .borders(Borders::ALL),
                        )
                        .wrap(Wrap { trim: false }),
                    sections[2],
                );

                frame.render_widget(
                    Paragraph::new(app.input.as_str()).block(
                        Block::default()
                            .title("Command Editor")
                            .borders(Borders::ALL),
                    ),
                    sections[3],
                );

                frame.render_widget(
                    Paragraph::new(
                        "Enter Run | Tab Complete | Up/Down History | PgUp/PgDn Scroll | Esc Quit",
                    ),
                    sections[4],
                );
            })
            .map_err(|error| error.to_string())?;

        if !event::poll(Duration::from_millis(100)).map_err(|error| error.to_string())? {
            continue;
        }

        if let Event::Key(key) = event::read().map_err(|error| error.to_string())? {
            if key.kind != KeyEventKind::Press {
                continue;
            }

            match key.code {
                KeyCode::Esc => app.quit = true,

                KeyCode::Char(character)
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && character == char::from(99) =>
                {
                    app.quit = true;
                }

                KeyCode::Enter => app.submit(),

                KeyCode::Tab => app.autocomplete(),

                KeyCode::Up => app.history_up(),

                KeyCode::Down => app.history_down(),

                KeyCode::Backspace => {
                    app.input.pop();
                }

                KeyCode::PageUp => {
                    app.scroll = app.scroll.saturating_sub(5);
                }

                KeyCode::PageDown => {
                    app.scroll = app.scroll.saturating_add(5);
                }

                KeyCode::F(1) => {
                    app.view = View::Packet;
                    app.scroll = 0;
                }

                KeyCode::F(2) => {
                    app.view = View::Inspector;
                    app.scroll = 0;
                }

                KeyCode::F(3) => {
                    app.view = View::History;
                    app.scroll = 0;
                }

                KeyCode::Char(character)
                    if !character.is_control()
                        && !key.modifiers.contains(KeyModifiers::CONTROL)
                        && app.input.len() < 140000 =>
                {
                    app.input.push(character);
                }

                _ => {}
            }
        }
    }

    Ok(())
}
