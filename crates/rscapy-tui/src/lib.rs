//! RScapy terminal workbench.

#![forbid(unsafe_code)]

pub mod app;
pub mod events;
pub mod hexview;
pub mod renderer;
pub mod views;

pub mod inspector;
pub mod layout;
pub mod widgets;

use std::io::{self, stdout};
use std::time::Duration;

use crossterm::{
    event::{self, Event},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

use ratatui::{Terminal, backend::CrosstermBackend};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();

        let _ = execute!(stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
    }
}

pub fn run() -> io::Result<()> {
    let mut app = app::App::new()?;

    enable_raw_mode()?;

    let _guard = TerminalGuard;

    execute!(stdout(), EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;

    while !app.exit {
        terminal.draw(|frame| renderer::draw(frame, &app))?;

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
        {
            events::handle(&mut app, key);
        }
    }

    Ok(())
}

pub mod packet_workbench;

pub mod unified_runtime;

pub mod dracula;

pub mod syntax;

pub mod scroll_engine;

pub mod professional_ui;

pub mod workspace_layout;

pub mod advanced_workspace;

pub mod live_dashboard;

mod graph_panel;

mod dissection_panel;
