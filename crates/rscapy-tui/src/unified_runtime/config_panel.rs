use super::{KeyCode, KeyModifiers, UnifiedApp, dracula};
use crossterm::event::KeyEvent;
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    widgets::{List, ListState, Paragraph, Wrap},
};
use rscapy_script::{config::Config, config_catalog};

// Deliberate allowlist: newly registered runtime keys never become editable implicitly.
const GROUPS: &[(&str, &[&str])] = &[
    (
        "Capture",
        &["iface", "filter", "snaplen", "timeout_ms", "monitor"],
    ),
    ("History", &["history_limit"]),
    ("Display", &["verbose", "theme"]),
    ("Storage", &["autosave"]),
    (
        "Runtime",
        &[
            "version", "ifaces", "layers", "commands", "route", "route6", "wireless",
        ],
    ),
];

#[derive(Clone, Copy)]
struct Entry {
    group: &'static str,
    key: &'static str,
    writable: bool,
}

enum Action {
    Save,
    Load,
    Reset,
    Switch(String),
}

enum Mode {
    Browse,
    Search,
    Edit(Entry, String),
    Profiles(Vec<String>, usize),
    NewProfile(String),
    Confirm(Action),
}

pub(super) struct Panel {
    config: Config,
    mode: Mode,
    query: String,
    selected: usize,
    scroll: u16,
    message: String,
    // Catalog lookups may enumerate interfaces or routes. Never repeat them per frame.
    info: Option<(&'static str, String)>,
}

// Share one pending lookup across panel reopenings. Never wait for iw on the UI thread.
fn wireless_details() -> Option<String> {
    use std::{
        sync::Mutex,
        thread::{Builder, JoinHandle},
    };
    static JOB: Mutex<Option<JoinHandle<String>>> = Mutex::new(None);
    let mut job = JOB.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(worker) = job.as_ref() {
        if !worker.is_finished() {
            return None;
        }
        return job
            .take()?
            .join()
            .ok()
            .or_else(|| Some("Wireless lookup failed".into()));
    }
    match Builder::new()
        .spawn(|| config_catalog::get("wireless").unwrap_or_else(|| "Unavailable".into()))
    {
        Ok(worker) => {
            *job = Some(worker);
            None
        }
        Err(error) => Some(format!("Wireless lookup unavailable: {error}")),
    }
}

impl UnifiedApp {
    pub(super) fn config_key(&mut self, key: KeyEvent) -> bool {
        if key.code == KeyCode::F(10)
            || (key.code == KeyCode::Char('x') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            return false;
        }
        if key.modifiers == KeyModifiers::ALT && matches!(key.code, KeyCode::Char('c' | 'C')) {
            if self.config_panel.take().is_none() {
                self.command_popup = None;
                self.completion_popup = None;
                self.config_panel = Some(Panel {
                    config: self.runtime.config(),
                    mode: Mode::Browse,
                    query: String::new(),
                    selected: 0,
                    scroll: 0,
                    message: String::new(),
                    info: None,
                });
            }
            return true;
        }
        let Some(panel) = &mut self.config_panel else {
            return false;
        };
        if !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
            && !panel.key(key.code)
        {
            self.config_panel = None;
        }
        true
    }
}

fn move_index(index: &mut usize, len: usize, code: KeyCode) {
    let last = len.saturating_sub(1);
    *index = match code {
        KeyCode::Up | KeyCode::Char('k') => index.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => (*index + 1).min(last),
        KeyCode::Home | KeyCode::Char('g') => 0,
        KeyCode::End | KeyCode::Char('G') => last,
        _ => *index,
    };
}

fn type_char(text: &mut String, code: KeyCode, limit: usize) {
    match code {
        KeyCode::Backspace => {
            text.pop();
        }
        KeyCode::Char(c) if !c.is_control() && text.len() + c.len_utf8() <= limit => text.push(c),
        _ => {}
    }
}

impl Panel {
    fn entries(&self) -> Vec<Entry> {
        let query = self.query.to_ascii_lowercase();
        let query = query.strip_prefix("conf.").unwrap_or(&query);
        let mut entries = Vec::new();
        for &(group, keys) in GROUPS {
            for &key in keys {
                if group.to_ascii_lowercase().contains(query) || key.contains(query) {
                    entries.push(Entry {
                        group,
                        key,
                        writable: group != "Runtime",
                    });
                }
            }
        }
        entries
    }

    fn apply(config: &Config, action: &Action) -> Result<(), String> {
        match action {
            Action::Save => config.save(),
            Action::Load => config.load(),
            Action::Reset => config.reset(),
            Action::Switch(name) => config.switch(name),
        }
    }

    fn key(&mut self, code: KeyCode) -> bool {
        self.message.clear();
        match &mut self.mode {
            Mode::Confirm(action) => match code {
                KeyCode::Char('y' | 'Y') => {
                    self.message =
                        Self::apply(&self.config, action).map_or_else(|e| e, |()| "Done".into());
                    self.mode = Mode::Browse;
                }
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('n' | 'N') => {
                    self.mode = Mode::Browse
                }
                _ => {}
            },
            Mode::NewProfile(name) => match code {
                KeyCode::Esc => self.mode = Mode::Browse,
                KeyCode::Enter => self.mode = Mode::Confirm(Action::Switch(name.clone())),
                _ => type_char(name, code, 80),
            },
            Mode::Profiles(names, index) => match code {
                KeyCode::Char('n') => self.mode = Mode::NewProfile(String::new()),
                KeyCode::Esc | KeyCode::Char('q') => self.mode = Mode::Browse,
                KeyCode::Enter => {
                    if let Some(name) = names.get(*index) {
                        self.mode = Mode::Confirm(Action::Switch(name.clone()));
                    }
                }
                _ => move_index(index, names.len(), code),
            },
            Mode::Edit(entry, text) => match code {
                KeyCode::Esc => self.mode = Mode::Browse,
                KeyCode::Enter => match self.config.set(entry.key, text) {
                    Ok(()) => {
                        self.message = format!("Updated {}", entry.key);
                        self.mode = Mode::Browse;
                    }
                    Err(error) => self.message = error,
                },
                KeyCode::Delete => text.clear(),
                _ => type_char(text, code, 4096),
            },
            Mode::Search => match code {
                KeyCode::Esc => {
                    self.query.clear();
                    self.mode = Mode::Browse;
                }
                KeyCode::Enter => self.mode = Mode::Browse,
                _ => {
                    type_char(&mut self.query, code, 80);
                    self.selected = 0;
                    self.scroll = 0;
                }
            },
            Mode::Browse => {
                let entries = self.entries();
                let current = entries.get(self.selected).copied();
                match code {
                    KeyCode::Esc if !self.query.is_empty() => {
                        self.query.clear();
                        self.selected = 0;
                    }
                    KeyCode::Esc | KeyCode::Char('q') => return false,
                    KeyCode::Char('/') => {
                        self.scroll = 0;
                        self.selected = 0;
                        self.mode = Mode::Search;
                    }
                    KeyCode::Char('p') => {
                        let names = self.config.profiles();
                        let active = self.config.profile();
                        let index = names.iter().position(|name| name == &active).unwrap_or(0);
                        self.scroll = 0;
                        self.mode = Mode::Profiles(names, index);
                    }
                    KeyCode::Char('s') => self.mode = Mode::Confirm(Action::Save),
                    KeyCode::Char('l') => self.mode = Mode::Confirm(Action::Load),
                    KeyCode::Char('r') => self.mode = Mode::Confirm(Action::Reset),
                    KeyCode::Enter | KeyCode::Char('i' | 'e') => {
                        if let Some(entry) = current {
                            if entry.writable {
                                match self.config.get(entry.key) {
                                    Ok(value) => self.mode = Mode::Edit(entry, value),
                                    Err(error) => self.message = error,
                                }
                            } else {
                                self.message = "Read-only runtime information".into();
                            }
                        }
                    }
                    KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(3),
                    KeyCode::PageDown => self.scroll = self.scroll.saturating_add(3),
                    _ => move_index(&mut self.selected, entries.len(), code),
                }
                if entries.get(self.selected).map(|e| e.key) != current.map(|e| e.key)
                    || code == KeyCode::Esc
                {
                    self.scroll = 0;
                    self.info = None;
                }
            }
        }
        true
    }

    fn details(&mut self, entry: Entry) -> String {
        let key = entry.key;
        if entry.writable {
            // Runtime help includes the current value, default, source and validation rules.
            format!(
                "conf.{key} — Current / default / help\n{}",
                self.config.help(key)
            )
        } else {
            if self.info.as_ref().map(|(name, _)| *name) != Some(key) {
                let value = if key == "wireless" {
                    let Some(value) = wireless_details() else {
                        return "Reading wireless inventory…".into();
                    };
                    value
                } else {
                    config_catalog::get(key).unwrap_or_else(|| "Unavailable".into())
                };
                self.info = Some((key, value));
            }
            let value = self.info.as_ref().map_or("", |(_, value)| value);
            format!("conf.{key} [read-only]\n{value}")
        }
    }

    pub(super) fn render(&mut self, frame: &mut Frame<'_>, armed: bool) {
        let area = frame.area();
        frame.render_widget(
            ratatui::widgets::Block::default().style(dracula::base()),
            area,
        );
        let [header, safety, body, prompt, feedback, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .areas(area);
        let state = if self.config.dirty() {
            "* dirty"
        } else {
            "clean"
        };
        frame.render_widget(
            Paragraph::new(format!(
                " Config | {} | {state} | rev {} | /{}",
                self.config.profile(),
                self.config.revision(),
                self.query
            ))
            .style(dracula::chrome().fg(dracula::CYAN)),
            header,
        );
        let network = if armed {
            "ARMED (one shot)"
        } else {
            "not armed"
        };
        frame.render_widget(
            Paragraph::new(format!(
                " Network: {network} | Settings never grant permissions or start capture"
            ))
            .style(dracula::base().fg(dracula::ORANGE)),
            safety,
        );
        let entries = self.entries();
        let [list, detail] =
            Layout::horizontal([Constraint::Max(31), Constraint::Min(15)]).areas(body);
        let (items, selected, title) = if let Mode::Profiles(names, index) = &self.mode {
            (names.clone(), *index, " Profiles ")
        } else {
            (
                entries
                    .iter()
                    .map(|e| format!("{:<10} {}", e.group, e.key))
                    .collect(),
                self.selected,
                " Settings ",
            )
        };
        frame.render_stateful_widget(
            List::new(items)
                .block(dracula::panel(title, dracula::PURPLE))
                .highlight_style(dracula::base().bg(dracula::CURRENT_LINE).fg(dracula::GREEN))
                .highlight_symbol("> "),
            list,
            &mut ListState::default().with_selected(Some(selected)),
        );
        let text = if matches!(self.mode, Mode::Profiles(..)) {
            format!(
                "Active: {}\nEnter to select a profile",
                self.config.profile()
            )
        } else if let Some(entry) = entries.get(self.selected) {
            self.details(*entry)
        } else {
            "No matches".into()
        };
        frame.render_widget(
            Paragraph::new(text)
                .block(dracula::panel(" Details ", dracula::CYAN))
                .wrap(Wrap { trim: false })
                .scroll((self.scroll, 0)),
            detail,
        );
        let line = match &self.mode {
            Mode::Browse => {
                " / Search | Enter/i Edit | p Profiles | s Save | l Load | r Reset".into()
            }
            Mode::Search => format!(" Search: {}_", self.query),
            Mode::Edit(entry, text) => format!(" {}: {text}_", entry.key),
            Mode::Profiles(..) => " j/k Select | Enter Switch | n New profile | Esc Cancel".into(),
            Mode::NewProfile(name) => format!(" Profile name: {name}_"),
            Mode::Confirm(action) => match action {
                Action::Save => " Save profile to disk? [y/N]".into(),
                Action::Load => " Load from disk and replace current settings? [y/N]".into(),
                Action::Reset => " Reset current settings to defaults? [y/N]".into(),
                Action::Switch(name) => format!(" [y/N] Switch/create profile: {name}?"),
            },
        };
        let offset = if matches!(
            self.mode,
            Mode::Search | Mode::Edit(..) | Mode::NewProfile(_)
        ) {
            ratatui::text::Line::raw(&line)
                .width()
                .saturating_sub(prompt.width as usize)
        } else {
            0
        };
        frame.render_widget(
            Paragraph::new(line)
                .scroll((0, offset as u16))
                .style(dracula::chrome().fg(dracula::GREEN)),
            prompt,
        );
        frame.render_widget(
            Paragraph::new(format!("{}\n{}", self.message, self.config.warning()))
                .style(dracula::base().fg(dracula::YELLOW)),
            feedback,
        );
        frame.render_widget(Paragraph::new(" ↑↓/jk Move | g/G First/Last | PgUp/Dn Details | Esc Back | Alt+C Close\n Enter Apply | Del Clear edit | Ctrl+X Cancel capture | F10 Exit").style(dracula::chrome().fg(dracula::CYAN)), footer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscapy_script::interactive_runtime::InteractiveRuntime;

    fn open(config: Config) -> UnifiedApp {
        let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_config(config));
        assert!(app.config_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::ALT)));
        app
    }

    fn type_keys(panel: &mut Panel, keys: &str) {
        for c in keys.chars() {
            assert!(panel.key(match c {
                '\n' => KeyCode::Enter,
                '\u{7f}' => KeyCode::Delete,
                _ => KeyCode::Char(c),
            }));
        }
    }

    #[test]
    fn renders_runtime_values_and_empty_search_without_stale_selection() {
        let mut app = open(Config::default());
        let panel = app.config_panel.as_mut().unwrap();
        panel.config.set("snaplen", "512").unwrap();
        type_keys(panel, "/conf.snap\n");
        let render = |panel: &mut Panel, width, height| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| panel.render(frame, false)).unwrap();
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
        };
        let screen = render(panel, 100, 24);
        for label in ["dirty", "snaplen", "512", "default:", "not armed"] {
            assert!(screen.contains(label), "missing {label}");
        }
        type_keys(panel, "/zzz\nGi");
        assert!(render(panel, 80, 20).contains("No matches"));
        assert!(matches!(panel.mode, Mode::Browse));
        render(panel, 10, 4);
        panel.key(KeyCode::Esc);
        let entries = panel.entries();
        assert_eq!(entries.len(), 16);
        let mut writable: Vec<_> = entries
            .iter()
            .filter(|e| e.writable)
            .map(|e| e.key.to_owned())
            .collect();
        writable.sort();
        assert_eq!(
            writable,
            [
                "autosave",
                "filter",
                "history_limit",
                "iface",
                "monitor",
                "snaplen",
                "theme",
                "timeout_ms",
                "verbose"
            ]
        );
    }

    #[test]
    fn display_edits_update_the_runtime() {
        let mut app = open(Config::default());
        let panel = app.config_panel.as_mut().unwrap();
        type_keys(panel, "/verbose\ni\u{7f}3\n");
        panel.key(KeyCode::Esc);
        type_keys(panel, "/theme\ni\u{7f}monochrome\n");
        let settings = app.runtime.config().snapshot();
        assert_eq!(settings.verbose, 3);
        assert_eq!(settings.theme, "monochrome");
    }

    #[test]
    fn edits_validate_and_share_without_granting_permissions() {
        let mut app = open(Config::default());
        let config = app.runtime.config();
        let panel = app.config_panel.as_mut().unwrap();
        let revision = config.revision();
        type_keys(panel, "/SNAP\ni\u{7f}0\n");
        assert!(!panel.message.is_empty());
        assert!(matches!(panel.mode, Mode::Edit(..)));
        assert_eq!(config.revision(), revision);
        type_keys(panel, "\u{7f}512\n");
        assert_eq!(config.get("snaplen").unwrap(), "512");
        assert!(config.dirty());
        panel.key(KeyCode::Esc);
        type_keys(panel, "/runtime\nGki");
        assert!(matches!(panel.mode, Mode::Browse));
        assert!(panel.message.contains("Read-only"));
        assert!(!app.runtime.network_armed());
    }

    #[test]
    fn profile_and_storage_changes_require_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::at(dir.path().join("config"));
        let mut app = open(config.clone());
        let panel = app.config_panel.as_mut().unwrap();
        let original = config.profile();
        type_keys(panel, "pnlab\n");
        assert_eq!(config.profile(), original);
        type_keys(panel, "y");
        assert_eq!(config.profile(), "lab");
        config.set("snaplen", "128").unwrap();
        type_keys(panel, "snrnln");
        assert!(config.dirty());
        assert_eq!(config.get("snaplen").unwrap(), "128");
        type_keys(panel, "sy");
        assert!(!config.dirty(), "{}", panel.message);
        type_keys(panel, "ry");
        assert_eq!(config.get("snaplen"), Config::default().get("snaplen"));
        type_keys(panel, "ly");
        assert_eq!(config.get("snaplen").unwrap(), "128");
    }

    #[test]
    fn modal_preserves_one_shot_and_global_controls() {
        let mut app = open(Config::default());
        assert!(app.config_key(KeyEvent::from(KeyCode::F(12))));
        assert!(!app.runtime.network_armed());
        app.runtime.arm_network();
        assert!(app.config_key(KeyEvent::from(KeyCode::F(5))));
        assert!(app.runtime.network_armed());
        assert!(!app.config_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL)));
        assert!(!app.config_key(KeyEvent::from(KeyCode::F(10))));
        assert!(app.config_key(KeyEvent::from(KeyCode::Esc)));
        assert!(app.config_panel.is_none());
        assert!(app.runtime.network_armed());
    }

    #[test]
    fn editor_completes_dotted_members_and_popup_without_repeating_prefix() {
        let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_config(Config::default()));
        app.editor.insert_str("// α\nprint(conf.snapl);");
        for _ in 0..2 {
            app.editor.move_cursor(tui_textarea::CursorMove::Back);
        }
        app.completion();
        assert_eq!(app.source(), "// α\nprint(conf.snaplen);");
        app.replace_source("conf.");
        app.editor.move_cursor(tui_textarea::CursorMove::End);
        app.completion();
        let selected = app
            .completion_popup
            .as_ref()
            .unwrap()
            .selected_item()
            .unwrap()
            .to_owned();
        assert!(selected.starts_with("conf."));
        assert!(app.handle_popup_key(KeyEvent::from(KeyCode::Tab)));
        assert_eq!(app.source(), selected);
    }
}
