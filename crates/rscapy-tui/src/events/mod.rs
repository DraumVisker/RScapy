use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::app::{App, View};

pub fn handle(app: &mut App, key: KeyEvent) {
    if key.kind == KeyEventKind::Release {
        return;
    }

    match key.code {
        KeyCode::F(1) => {
            app.view = if app.view == View::Help {
                View::Editor
            } else {
                View::Help
            };
        }

        KeyCode::F(2) => {
            app.history_index = app.history.len().saturating_sub(1);

            app.view = View::History;
        }

        KeyCode::F(3) => app.glance = !app.glance,

        KeyCode::F(4) => {
            app.view = if app.view == View::Inspector {
                View::Editor
            } else {
                View::Inspector
            };
        }

        KeyCode::F(5) => {
            app.execute();
            app.view = View::Editor;
        }

        KeyCode::F(6) => app.next_variable(),

        KeyCode::F(7) => app.save(),

        KeyCode::F(8) => app.restore(),

        KeyCode::F(9) => {
            app.set_code("");
            app.view = View::Editor;
        }

        KeyCode::F(10) => {
            if app.dirty && app.status != "Unsaved workspace: F10 again to exit" {
                app.status = "Unsaved workspace: F10 again to exit".into();
            } else {
                app.exit = true;
            }
        }

        KeyCode::Esc => app.view = View::Editor,

        KeyCode::PageUp => {
            app.output_scroll = app.output_scroll.saturating_add(5);
        }

        KeyCode::PageDown => {
            app.output_scroll = app.output_scroll.saturating_sub(5);
        }

        KeyCode::Up if app.view == View::History => {
            app.history_index = app.history_index.saturating_sub(1);
        }

        KeyCode::Down if app.view == View::History => {
            app.history_index = (app.history_index + 1).min(app.history.len().saturating_sub(1));
        }

        KeyCode::Enter if app.view == View::History => {
            if let Some(code) = app.history.get(app.history_index).cloned() {
                app.set_code(&code);
            }

            app.view = View::Editor;
        }

        KeyCode::Up if key.modifiers.contains(KeyModifiers::ALT) => {
            app.previous_history();
            app.view = View::Editor;
        }

        KeyCode::Down if key.modifiers.contains(KeyModifiers::ALT) => {
            app.next_history();
            app.view = View::Editor;
        }

        _ if app.view == View::Editor
            && (app.code().len() < crate::views::MAX_BLOCK_SIZE
                || matches!(
                    key.code,
                    KeyCode::Backspace
                        | KeyCode::Delete
                        | KeyCode::Left
                        | KeyCode::Right
                        | KeyCode::Up
                        | KeyCode::Down
                )) =>
        {
            app.editor.input(key);
        }

        _ => {}
    }
}
