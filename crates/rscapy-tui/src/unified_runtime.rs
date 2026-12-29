use crossterm::event::KeyEvent;
#[cfg(test)]
mod completion_tests;
mod config_panel;
pub(crate) mod export;

fn numbered(key: KeyEvent) -> KeyEvent {
    if key.modifiers != KeyModifiers::CONTROL {
        return key;
    }
    let alt = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::ALT);
    match key.code {
        KeyCode::Char('1') => alt('c'),
        KeyCode::Char('2') => alt('g'),
        KeyCode::Char('3') => alt('d'),
        KeyCode::Char('4') => KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ),
        KeyCode::Char(c @ '5'..='9') => {
            KeyEvent::new(KeyCode::F(c as u8 - b'0'), KeyModifiers::NONE)
        }
        _ => key,
    }
}

use std::io;

use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, KeyboardEnhancementFlags, MouseEventKind,
    PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};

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

use crate::dissection_panel::DissectionPanel;
use crate::dracula;
use crate::graph_panel::GraphPanel;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorMode {
    Plain,
    Normal,
    Insert,
}

impl EditorMode {
    fn title(self) -> &'static str {
        match self {
            Self::Plain => " Script Editor ",
            Self::Normal => " [NORMAL] Script Editor ",
            Self::Insert => " [INSERT] Script Editor ",
        }
    }
}

pub struct UnifiedApp {
    config_panel: Option<config_panel::Panel>,
    editor_mode: EditorMode,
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
    layout: crate::workspace_layout::WorkspaceLayout,
    capture_index: usize,
    layer_index: usize,
    layer_hex: bool,
    palette: bool,
    tree_mode: bool,
    protocol_colors: bool,
    expanded_layers: std::collections::BTreeSet<usize>,
    command_popup: Option<crate::advanced_workspace::ChoicePopup>,
    completion_popup: Option<crate::advanced_workspace::ChoicePopup>,
}

impl Default for UnifiedApp {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedApp {
    pub fn new() -> Self {
        Self::with_runtime(InteractiveRuntime::new())
    }

    fn with_runtime(runtime: InteractiveRuntime) -> Self {
        let mut editor = TextArea::default();
        dracula::editor_style(&mut editor);

        Self {
            runtime,
            editor,
            config_panel: None,
            editor_mode: EditorMode::Plain,
            output: String::new(),
            view: View::Editor,
            scrolls: [ScrollState::default(); 6],
            focus: 0,
            panels: [Rect::default(); 4],
            navigation: Vec::new(),
            history_index: None,
            draft: None,
            status: "Offline runtime ready".into(),
            layout: crate::workspace_layout::WorkspaceLayout::default(),
            capture_index: 0,
            layer_index: 0,
            layer_hex: false,
            palette: false,
            tree_mode: false,
            protocol_colors: true,
            expanded_layers: std::collections::BTreeSet::new(),
            command_popup: None,
            completion_popup: None,
        }
    }

    pub fn source(&self) -> String {
        self.editor.lines().join(&char::from(10).to_string())
    }

    fn editor_key(&mut self, key: crossterm::event::KeyEvent) {
        if self.focus != 0 {
            return;
        }
        if key.code == KeyCode::F(11) && key.modifiers.is_empty() {
            self.editor.cancel_selection();
            self.editor_mode = match self.editor_mode {
                EditorMode::Plain => EditorMode::Normal,
                _ => EditorMode::Plain,
            };
        } else if self.editor_mode == EditorMode::Normal {
            if key.modifiers.difference(KeyModifiers::SHIFT).is_empty() {
                self.normal_key(key.code);
            }
        } else if self.editor_mode == EditorMode::Insert && key.code == KeyCode::Esc {
            self.editor.cancel_selection();
            self.editor_mode = EditorMode::Normal;
        } else if self.source().len() < MAX_SOURCE {
            self.editor.input(key);
        } else {
            self.status = "Editor size limit reached".into();
        }
    }

    fn normal_key(&mut self, code: KeyCode) {
        use tui_textarea::{CursorMove, DataCursor};

        let DataCursor(row, col) = self.editor.cursor();
        // TextArea's cursor is a character index and may sit just past the last character.
        let has_char = || self.editor.lines()[row].chars().nth(col).is_some();
        match code {
            KeyCode::Char('h') | KeyCode::Left if col > 0 => {
                self.editor.move_cursor(CursorMove::Back)
            }
            KeyCode::Char('l') | KeyCode::Right if has_char() => {
                self.editor.move_cursor(CursorMove::Forward)
            }
            KeyCode::Char('j') | KeyCode::Down => self.editor.move_cursor(CursorMove::Down),
            KeyCode::Char('k') | KeyCode::Up => self.editor.move_cursor(CursorMove::Up),
            KeyCode::Char('0') | KeyCode::Home => self.editor.move_cursor(CursorMove::Head),
            KeyCode::Char('$') | KeyCode::End => self.editor.move_cursor(CursorMove::End),
            KeyCode::Char('w') => self.editor.move_cursor(CursorMove::WordForward),
            KeyCode::Char('b') => self.editor.move_cursor(CursorMove::WordBack),
            KeyCode::Char('x') if has_char() => {
                self.editor.delete_next_char();
            }
            KeyCode::Char('u') => {
                self.editor.undo();
            }
            KeyCode::Char(c @ ('i' | 'a' | 'I' | 'A')) => {
                match c {
                    'a' if has_char() => self.editor.move_cursor(CursorMove::Forward),
                    'I' => self.editor.move_cursor(CursorMove::Head),
                    'A' => self.editor.move_cursor(CursorMove::End),
                    _ => {}
                }
                self.editor_mode = EditorMode::Insert;
            }
            _ => {}
        }
    }

    pub fn replace_source(&mut self, source: &str) {
        self.completion_popup = None;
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
        self.expanded_layers.clear();
        self.command_popup = None;
        self.completion_popup = None;

        self.layer_index = 0;
        self.layer_hex = false;
        self.capture_index = 0;
        self.palette = false;

        let settings = self.runtime.config().snapshot();
        let outcome = if result.success {
            "Execution completed"
        } else {
            "Execution failed"
        };
        self.status = match settings.verbose {
            0 if result.success => String::new(),
            0 | 1 => outcome.into(),
            level => {
                let mut status = format!(
                    "{outcome} | {} B in, {} B out",
                    source.len(),
                    self.output.len()
                );
                if level == 3 {
                    status.push_str(&format!(
                        " | history {}/{}",
                        self.runtime.history().len(),
                        settings.history_limit
                    ));
                }
                status
            }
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

    fn completion_token(&self) -> (&str, &str) {
        let tui_textarea::DataCursor(row, column) = self.editor.cursor();
        let line = &self.editor.lines()[row];
        let offset = line
            .char_indices()
            .nth(column)
            .map_or(line.len(), |(i, _)| i);
        let (left, right) = line.split_at(offset);
        let boundary = |c: char| !c.is_ascii_alphanumeric() && c != '_';
        let mut prefix = left.rsplit(boundary).next().unwrap_or_default();
        let before = &left[..left.len() - prefix.len()];
        if let Some(base) = before.strip_suffix("conf.")
            && !base.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.'))
        {
            prefix = &left[base.len()..];
        }
        let tail = if prefix.is_empty() {
            ""
        } else {
            right.split(boundary).next().unwrap_or_default()
        };
        (prefix, tail)
    }

    fn apply_completion(&mut self, item: &str) {
        use tui_textarea::{CursorMove, DataCursor};

        let (prefix, tail) = self.completion_token();
        let Some(suffix) = item.strip_prefix(prefix) else {
            return;
        };
        let lines = self.editor.lines();
        let bytes = lines.iter().map(String::len).sum::<usize>() + lines.len() - 1;
        if (bytes - tail.len()).saturating_add(suffix.len()) > MAX_SOURCE {
            self.status = "Editor size limit reached".into();
            return;
        }

        // Keep matching text in place so a completed token only moves the cursor,
        // and filling a gap is a single undoable insertion.
        let shared = suffix
            .bytes()
            .zip(tail.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &suffix[shared..];
        let tail = &tail[shared..];
        let remaining = tail.len();
        let missing = suffix.strip_suffix(tail);
        let DataCursor(row, column) = self.editor.cursor();
        let end = column + shared + remaining;
        let selection_end = if end == lines[row].chars().count() {
            CursorMove::End
        } else if let (Ok(row), Ok(end)) = (row.try_into(), end.try_into()) {
            CursorMove::Jump(row, end)
        } else {
            self.status = "Editor size limit reached".into();
            return;
        };

        self.editor.cancel_selection();
        for _ in 0..shared {
            self.editor.move_cursor(CursorMove::Forward);
        }
        if let Some(missing) = missing {
            self.editor.insert_str(missing);
            for _ in 0..remaining {
                self.editor.move_cursor(CursorMove::Forward);
            }
        } else {
            self.editor.start_selection();
            self.editor.move_cursor(selection_end);
            self.editor.insert_str(suffix);
        }
        self.status = format!("Completed {item}");
    }

    fn completion(&mut self) {
        let (token, _) = self.completion_token();
        let candidates = self.runtime.complete(token);

        if candidates.is_empty() {
            self.status = "No matching completions".into();
            return;
        }

        if candidates.len() == 1 && !token.is_empty() {
            self.apply_completion(&candidates[0]);
            return;
        }

        let mut popup = crate::advanced_workspace::ChoicePopup {
            query: token.to_owned(),
            ..Default::default()
        };

        popup.replace_items(candidates.into_iter().take(128).collect());

        self.completion_popup = Some(popup);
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

    fn protocol_ranges(&self) -> Vec<crate::advanced_workspace::ProtocolRange> {
        if !self.protocol_colors {
            return Vec::new();
        }

        self.runtime.inspected_snapshot().map_or_else(
            |_| Vec::new(),
            |(_, layers)| {
                layers
                    .into_iter()
                    .map(|layer| crate::advanced_workspace::ProtocolRange {
                        offset: layer.offset,
                        length: layer.length,
                    })
                    .collect()
            },
        )
    }

    fn tree_text(&self) -> String {
        let Ok((bytes, layers)) = self.runtime.inspected_snapshot() else {
            return "No decoded packet".into();
        };

        let mut lines = vec![
            format!(
                "Protocol tree | {} bytes | {} layers",
                bytes.len(),
                layers.len(),
            ),
            "Up/Down: layer | Enter: expand | Ctrl+T: detail".into(),
        ];

        for layer in &layers {
            let selected = if layer.index == self.layer_index {
                ">"
            } else {
                " "
            };

            let expanded = self.expanded_layers.contains(&layer.index);

            let marker = if expanded { "-" } else { "+" };

            lines.push(format!(
                "{selected} [{marker}] {} | {}..{}",
                layer.protocol,
                layer.offset,
                layer.offset.saturating_add(layer.length),
            ));

            if expanded {
                for (field, value) in &layer.fields {
                    let text = format!("{value:?}");

                    let clipped = text.chars().take(160).collect::<String>();

                    lines.push(format!("    {field}: {clipped}"));
                }
            }
        }

        lines.join(&char::from(10).to_string())
    }

    fn toggle_tree_layer(&mut self) {
        if self.layer_index >= self.runtime.inspected_layer_count() {
            return;
        }

        if !self.expanded_layers.remove(&self.layer_index) {
            self.expanded_layers.insert(self.layer_index);
        }

        self.scrolls[3].start();
    }

    fn open_command_popup(&mut self) {
        let mut popup = crate::advanced_workspace::ChoicePopup::default();

        popup.replace_items(
            crate::advanced_workspace::search_commands("")
                .into_iter()
                .map(|command| command.label().to_owned())
                .collect(),
        );

        self.palette = false;

        self.command_popup = Some(popup);
    }

    fn execute_workspace_command(&mut self, command: crate::advanced_workspace::Command) {
        use crate::advanced_workspace::Command;

        match command {
            Command::Editor => {
                self.select_navigation(Navigation::Editor);
            }

            Command::Console => {
                self.select_navigation(Navigation::Console);
            }

            Command::History => {
                self.select_navigation(Navigation::History);
            }

            Command::Help => {
                self.select_navigation(Navigation::Help);
            }

            Command::Capture => {
                self.select_navigation(Navigation::Capture);
            }

            Command::Inspector => {
                self.focus = 2;
            }

            Command::Hex => {
                self.focus = 3;
            }

            Command::ResetLayout => {
                self.layout.reset();
            }

            Command::ToggleTree => {
                self.tree_mode = !self.tree_mode;
                self.scrolls[3].start();
                self.focus = 2;
            }

            Command::ToggleColors => {
                self.protocol_colors = !self.protocol_colors;
            }

            Command::CancelCapture => {
                self.status = if self.runtime.cancel_capture_job() {
                    "Capture cancellation requested".into()
                } else {
                    "No background capture".into()
                };
            }
        }
    }

    fn handle_popup_key(&mut self, key: crossterm::event::KeyEvent) -> bool {
        if key.code == KeyCode::F(10) {
            return false;
        }

        if key.code == KeyCode::Char(char::from(120))
            && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            return false;
        }

        if self.command_popup.is_some() {
            match key.code {
                KeyCode::Esc => {
                    self.command_popup = None;
                }

                KeyCode::Enter => {
                    let selected = self
                        .command_popup
                        .take()
                        .and_then(|popup| popup.selected_item().map(str::to_owned));

                    if let Some(label) = selected
                        && let Some(command) = crate::advanced_workspace::Command::ALL
                            .into_iter()
                            .find(|command| command.label() == label)
                    {
                        self.execute_workspace_command(command);
                    }
                }

                _ => {
                    if let Some(popup) = self.command_popup.as_mut() {
                        match key.code {
                            KeyCode::Up => {
                                popup.move_selection(-1);
                            }

                            KeyCode::Down => {
                                popup.move_selection(1);
                            }

                            KeyCode::Backspace => {
                                popup.query.pop();

                                let items =
                                    crate::advanced_workspace::search_commands(&popup.query)
                                        .into_iter()
                                        .map(|command| command.label().to_owned())
                                        .collect();

                                popup.replace_items(items);
                            }

                            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                                popup.push_query(c);

                                let items =
                                    crate::advanced_workspace::search_commands(&popup.query)
                                        .into_iter()
                                        .map(|command| command.label().to_owned())
                                        .collect();

                                popup.replace_items(items);
                            }

                            _ => {}
                        }
                    }
                }
            }

            return true;
        }

        if self.completion_popup.is_some() {
            match key.code {
                KeyCode::Esc => {
                    self.completion_popup = None;
                }

                KeyCode::Enter | KeyCode::Tab => {
                    if let Some(popup) = self.completion_popup.take()
                        && let Some(item) = popup.selected_item()
                    {
                        self.apply_completion(item);
                    }
                }

                KeyCode::Up | KeyCode::Down => {
                    if let Some(popup) = self.completion_popup.as_mut() {
                        popup.move_selection(if key.code == KeyCode::Up { -1 } else { 1 });
                    }
                }

                _ => {
                    self.completion_popup = None;

                    return false;
                }
            }

            return true;
        }

        false
    }

    pub fn inspector(&self) -> String {
        if self.tree_mode {
            return self.tree_text();
        }
        self.runtime
            .inspect(&self.inspection_target())
            .unwrap_or_else(|error| error)
    }

    pub fn hex(&self) -> String {
        if self.layer_hex {
            return self
                .runtime
                .inspected_layer_hex(self.layer_index)
                .unwrap_or_else(|error| error);
        }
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

    fn move_capture_selection(&mut self, delta: i16) {
        let count = self.runtime.capture_count();

        if count == 0 {
            self.capture_index = 0;

            self.status = "No capture packets".into();

            return;
        }

        self.capture_index = self
            .capture_index
            .saturating_add_signed(isize::from(delta))
            .min(count - 1);

        self.status = format!("Capture selection: {} / {}", self.capture_index + 1, count,);
    }

    fn inspect_capture_selection(&mut self) {
        self.expanded_layers.clear();
        match self.runtime.select_capture_packet(self.capture_index) {
            Ok(()) => {
                self.layer_index = 0;
                self.layer_hex = false;

                self.scrolls[3].start();

                self.scrolls[4].start();

                self.status = format!("Inspecting capture packet {}", self.capture_index,);
            }

            Err(error) => {
                self.status = error;
            }
        }
    }

    fn move_layer_selection(&mut self, delta: i16) {
        let count = self.runtime.inspected_layer_count();

        if count == 0 {
            self.status = "No decoded layers".into();

            return;
        }

        self.layer_index = self
            .layer_index
            .saturating_add_signed(isize::from(delta))
            .min(count - 1);

        self.status = self
            .runtime
            .inspected_layer(self.layer_index)
            .unwrap_or_else(|error| error);

        self.layer_hex = true;

        self.scrolls[4].start();
    }

    fn selected_output(&self) -> String {
        if self.palette {
            return crate::workspace_layout::command_palette();
        }
        match self.view {
            View::Editor | View::Console => self.output.clone(),

            View::History => self.history_text(),

            View::Help => self.runtime.api_help(),
            View::Capture => format!(
                "Selected packet: {} | Enter to inspect{}{}",
                self.capture_index,
                char::from(10),
                self.runtime.capture_summary(),
            ),
        }
    }
}

// Apply after every workspace, overlay and popup has drawn, before terminal diffing.
fn finish_frame(frame: &mut ratatui::Frame, monochrome: bool) {
    use ratatui::style::{Color, Modifier};
    if !monochrome {
        return;
    }
    for cell in &mut frame.buffer_mut().content {
        match cell.bg {
            Color::Reset | dracula::BACKGROUND | dracula::SURFACE | dracula::CHROME => {}
            dracula::CURRENT_LINE => cell.modifier.insert(Modifier::UNDERLINED),
            _ => cell.modifier.insert(Modifier::REVERSED),
        }
        cell.fg = Color::Reset;
        cell.bg = Color::Reset;
        cell.underline_color = Color::Reset;
    }
}

struct TerminalGuard {
    enhanced_keys: bool,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.enhanced_keys {
            let _ = execute!(io::stdout(), PopKeyboardEnhancementFlags);
        }
        let _ = disable_raw_mode();

        let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
    }
}

pub fn launch() -> Result<(), String> {
    launch_app(UnifiedApp::new())
}

/// Start the full Dracula workspace with Scapy-compatible script views.
pub fn launch_with_scapy_views() -> Result<(), String> {
    let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_scapy_views());
    app.status = "Offline runtime ready | Scapy views".into();
    launch_app(app)
}

fn launch_app(mut app: UnifiedApp) -> Result<(), String> {
    enable_raw_mode().map_err(|error| error.to_string())?;

    let mut guard = TerminalGuard {
        enhanced_keys: false,
    };

    execute!(io::stdout(), EnterAlternateScreen, EnableMouseCapture)
        .map_err(|error| error.to_string())?;
    // Ask compatible terminals to distinguish Ctrl+digits from plain text.
    // The keyboard flag stack belongs to the active screen.
    if cfg!(unix) {
        execute!(
            io::stdout(),
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        )
        .map_err(|error| error.to_string())?;
        guard.enhanced_keys = true;
    }

    let backend = CrosstermBackend::new(io::stdout());

    let mut terminal = Terminal::new(backend).map_err(|error| error.to_string())?;

    let mut live = crate::live_dashboard::Dashboard::default();
    let mut graph: Option<GraphPanel> = None;
    let mut export: Option<export::Dialog> = None;
    let mut dissection: Option<DissectionPanel> = None;

    loop {
        live.tick();
        let monochrome = app.runtime.config().snapshot().theme == "monochrome";
        terminal
            .draw(|frame| {
                let mut render = |frame: &mut ratatui::Frame| {
                    let area = frame.area();

                    if let Some(dialog) = &export {
                        dialog.draw(frame);
                        return;
                    }
                    if let Some(panel) = &mut dissection {
                        panel.render(frame);
                        return;
                    }

                    if let Some(panel) = &mut graph {
                        panel.render(frame);
                        return;
                    }

                    if live.visible {
                        live.render(frame, app.runtime.network_armed());

                        return;
                    }

                    if let Some(panel) = &mut app.config_panel {
                        panel.render(frame, app.runtime.network_armed());
                        return;
                    }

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
                        .constraints([
                            Constraint::Percentage(app.layout.horizontal()),
                            Constraint::Percentage(100 - app.layout.horizontal()),
                        ])
                        .split(sections[2]);

                    let left = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Percentage(app.layout.vertical()),
                            Constraint::Percentage(100 - app.layout.vertical()),
                        ])
                        .split(body[0]);

                    let right = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Percentage(app.layout.vertical()),
                            Constraint::Percentage(100 - app.layout.vertical()),
                        ])
                        .split(body[1]);

                    app.editor.set_block(dracula::panel(
                        app.editor_mode.title(),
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

                    let inspector = if app.layer_hex {
                        format!(
                            "{}{}{}",
                            app.runtime
                                .inspected_layer(app.layer_index)
                                .unwrap_or_else(|error| error),
                            char::from(10),
                            app.inspector(),
                        )
                    } else {
                        app.inspector()
                    };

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

                    let ranges = app.protocol_ranges();

                    scroll_engine::render_panel_with_ranges(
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
                        &ranges,
                    );

                    professional_ui::render_status(
                        frame,
                        sections[3],
                        &if live.capture.is_some() {
                            live.status()
                        } else {
                            app.status.clone()
                        },
                        app.focus_name(),
                        app.runtime.network_armed(),
                    );

                    let [graphs, shortcuts] =
                        Layout::horizontal([Constraint::Length(44), Constraint::Min(0)])
                            .areas(sections[4]);
                    frame.render_widget(
                        ratatui::widgets::Paragraph::new(
                            " Ctrl+1 Config  2 Graphs  3 Fields  4 Live ",
                        )
                        .style(dracula::chrome().fg(dracula::CYAN)),
                        graphs,
                    );
                    professional_ui::render_shortcuts(frame, shortcuts, true);

                    if let Some(popup) = &app.command_popup {
                        crate::advanced_workspace::render_popup(frame, " Command Palette ", popup);
                    } else if let Some(popup) = &app.completion_popup {
                        crate::advanced_workspace::render_popup(frame, " API Completion ", popup);
                    }
                };
                render(frame);
                finish_frame(frame, monochrome);
            })
            .map_err(|error| error.to_string())?;

        if !event::poll(std::time::Duration::from_millis(150)).map_err(|error| error.to_string())? {
            let job = app.runtime.capture_job_status();

            if job != "Idle" {
                app.status = format!("Capture job: {job}");
            }

            continue;
        }

        let input = event::read().map_err(|error| error.to_string())?;

        if let Event::Mouse(mouse) = &input {
            if export.is_some() {
                continue;
            }
            if let Some(panel) = &mut dissection {
                panel.mouse(*mouse);
                continue;
            }

            if let Some(panel) = &mut graph {
                panel.mouse(*mouse);
                continue;
            }
            if live.visible {
                continue;
            }
            if app.config_panel.is_some()
                || app.command_popup.is_some()
                || app.completion_popup.is_some()
            {
                continue;
            }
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
                    MouseEventKind::Drag(crossterm::event::MouseButton::Left) if panel != 0 => {
                        let area = app.panels[panel];

                        app.focus = panel;

                        let slot = app.scroll_slot();

                        if mouse.column == area.right().saturating_sub(1) {
                            app.scrolls[slot].seek_vertical(
                                mouse.row.saturating_sub(area.y + 1),
                                area.height.saturating_sub(3),
                            );
                        } else if mouse.row == area.bottom().saturating_sub(1) {
                            app.scrolls[slot].seek_horizontal(
                                mouse.column.saturating_sub(area.x + 1),
                                area.width.saturating_sub(3),
                            );
                        }
                    }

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

            if key.code == KeyCode::Char(char::from(120))
                && key.modifiers.contains(KeyModifiers::CONTROL)
                && live.active()
            {
                live.stop();
                continue;
            }

            if key.code != KeyCode::F(10) {
                if let Some(dialog) = &mut export {
                    if !dialog.key(key, |format| {
                        if let Some(panel) = &dissection {
                            return panel.snapshot(format);
                        }
                        let mode = graph
                            .as_ref()
                            .and_then(GraphPanel::mode)
                            .ok_or("No chart selected")?;
                        app.runtime
                            .graph_export(mode, format)
                            .map(String::into_bytes)
                    }) {
                        export = None;
                    }
                    continue;
                }
                if key.code == KeyCode::Char('x') && key.modifiers.is_empty() {
                    if dissection.as_ref().is_some_and(DissectionPanel::can_export) {
                        export = Some(export::Dialog::new(&["svg", "png"]));
                        continue;
                    }
                    if let Some(mode) = graph.as_ref().and_then(GraphPanel::mode) {
                        export = Some(export::Dialog::new(match mode {
                            "layers" | "conversations" | "afterglow" => &["svg", "dot"],
                            _ => &["svg"],
                        }));
                        continue;
                    }
                }
            }
            let key = if !live.visible
                && dissection.is_none()
                && graph.is_none()
                && app.config_panel.is_none()
                && app.command_popup.is_none()
                && app.completion_popup.is_none()
            {
                numbered(key)
            } else {
                key
            };
            if !live.visible && dissection.is_none() && graph.is_none() && app.config_key(key) {
                continue;
            }

            if DissectionPanel::toggle(key) {
                if dissection.is_some() {
                    dissection = None;
                } else {
                    graph = None;

                    dissection = Some(DissectionPanel::open(&app.runtime, &live));
                }

                continue;
            }

            if let Some(panel) = &mut dissection
                && key.code != KeyCode::F(10)
            {
                if !panel.handle_key(key, &mut app.runtime) {
                    dissection = None;
                }
                continue;
            }

            if let Some(panel) = &mut graph {
                if key.code == KeyCode::Esc || GraphPanel::toggle(key) {
                    graph = None;
                    continue;
                }
                if key.code != KeyCode::F(10) {
                    panel.key(key, |mode| app.runtime.graph_preview(mode));
                    continue;
                }
            }

            let control = key.modifiers.contains(KeyModifiers::CONTROL);

            let shift = key.modifiers.contains(KeyModifiers::SHIFT);

            if control
                && shift
                && let KeyCode::Char(c) = key.code
            {
                match c.to_ascii_lowercase() {
                    'c' | 'b' => {
                        live.toggle();
                        continue;
                    }

                    's' => {
                        live.configure();
                        continue;
                    }

                    _ => {}
                }
            }

            if live.input(key, &mut app.runtime) {
                continue;
            }

            if live.active() && key.code == KeyCode::F(5) {
                app.runtime.restrict_to_background_send();
            }

            if app.handle_popup_key(key) {
                continue;
            }

            if GraphPanel::toggle(key) {
                graph = Some(GraphPanel::new(|mode| app.runtime.graph_preview(mode)));
                continue;
            }

            match key.code {
                KeyCode::Char(c)
                    if c == char::from(116) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.tree_mode = !app.tree_mode;

                    app.focus = 2;

                    app.scrolls[3].start();
                }

                KeyCode::Char(c)
                    if c == char::from(104) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.protocol_colors = !app.protocol_colors;
                }

                KeyCode::Enter if app.tree_mode && app.focus == 2 => {
                    app.toggle_tree_layer();
                }

                KeyCode::Up if app.tree_mode && app.focus == 2 && key.modifiers.is_empty() => {
                    app.move_layer_selection(-1);
                }

                KeyCode::Down if app.tree_mode && app.focus == 2 && key.modifiers.is_empty() => {
                    app.move_layer_selection(1);
                }

                KeyCode::Char(c)
                    if c == char::from(112) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.open_command_popup();
                }

                KeyCode::Esc if app.palette => {
                    app.palette = false;

                    app.scrolls[0].start();
                }

                KeyCode::Char(c)
                    if c == char::from(114) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.layout.reset();

                    app.status = "Workspace layout restored".into();
                }

                KeyCode::Left if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.layout.resize_horizontal(-5);
                }

                KeyCode::Right if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.layout.resize_horizontal(5);
                }

                KeyCode::Up if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.layout.resize_vertical(-5);
                }

                KeyCode::Down if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.layout.resize_vertical(5);
                }

                KeyCode::Char(c)
                    if c == char::from(110) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.move_layer_selection(1);
                }

                KeyCode::Char(c)
                    if c == char::from(98) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.move_layer_selection(-1);
                }

                KeyCode::Char(c)
                    if c == char::from(103) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    app.layer_hex = !app.layer_hex;

                    app.scrolls[4].start();
                }

                KeyCode::Up
                    if app.view == View::Capture && app.focus == 1 && key.modifiers.is_empty() =>
                {
                    app.move_capture_selection(-1);
                }

                KeyCode::Down
                    if app.view == View::Capture && app.focus == 1 && key.modifiers.is_empty() =>
                {
                    app.move_capture_selection(1);
                }

                KeyCode::Enter if app.view == View::Capture && app.focus == 1 => {
                    app.inspect_capture_selection();
                }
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

                    app.palette = false;

                    app.scrolls[0].start();
                }

                KeyCode::F(10) => {
                    live.stop();

                    app.runtime.cancel_capture_job();

                    break;
                }

                KeyCode::Char(c)
                    if c == char::from(120) && key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    if app.runtime.cancel_capture_job() {
                        app.status = "Capture cancellation requested".into();
                    } else {
                        app.status = "No background capture".into();
                    }
                }

                KeyCode::F(12) => {
                    if app.runtime.network_armed() {
                        app.runtime.revoke_network();

                        app.status = "Live transmission disabled".into();
                    } else {
                        app.runtime.arm_network();

                        if live.active() {
                            app.runtime.restrict_to_background_send();
                            app.status = "LIVE: one background send armed".into();
                        } else {
                            app.status = "LIVE: one live call armed".into();
                        }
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

                _ => app.editor_key(key),
            }
        }
    }

    terminal.show_cursor().map_err(|error| error.to_string())?;

    Ok(())
}

#[cfg(test)]
mod advanced_workspace_integration_tests {
    #[test]
    fn numbered_keys_leave_plain_digits_and_network_gate_alone() {
        let expected = [
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::ALT),
            KeyEvent::new(KeyCode::Char('g'), KeyModifiers::ALT),
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::ALT),
            KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL | KeyModifiers::SHIFT,
            ),
            KeyCode::F(5).into(),
            KeyCode::F(6).into(),
            KeyCode::F(7).into(),
            KeyCode::F(8).into(),
            KeyCode::F(9).into(),
        ];
        for (c, command) in ('1'..='9').zip(expected) {
            let plain = KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
            assert_eq!(numbered(plain), plain);
            let mapped = numbered(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
            assert_eq!(mapped, command);
            assert_ne!(mapped.code, KeyCode::F(12));
            assert_ne!(mapped.code, plain.code);
            let shifted = KeyEvent::new(plain.code, KeyModifiers::CONTROL | KeyModifiers::SHIFT);
            assert_eq!(numbered(shifted), shifted);
        }
    }

    use super::*;
    use crossterm::event::KeyEvent;

    #[test]
    fn submission_detail_never_suppresses_errors_or_output() {
        let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_config(Default::default()));
        app.replace_source("42");
        app.execute();
        assert_eq!(app.status, "Execution completed");
        for level in 0..=3 {
            app.replace_source(&format!("conf.verbose = {level}; 42"));
            app.execute();
            assert_eq!(app.output().trim(), "42");
            assert_eq!(app.status.is_empty(), level == 0);
            assert_eq!(app.status.contains("B in"), level >= 2);
            assert_eq!(app.status.contains("history "), level == 3);
            app.replace_source("throw \"visible error\";");
            app.execute();
            assert!(app.status.starts_with("Execution failed"));
            assert!(app.output().contains("visible error"));
        }
    }

    #[test]
    fn final_frame_preserves_cursor_and_text_when_switching_themes() {
        use ratatui::style::{Color, Modifier};
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(2, 1)).unwrap();
        for mono in [false, true, false] {
            terminal
                .draw(|frame| {
                    let cell = &mut frame.buffer_mut()[(0, 0)];
                    cell.set_symbol("x")
                        .set_fg(dracula::GREEN)
                        .set_bg(dracula::PURPLE);
                    cell.underline_color = dracula::RED;
                    cell.modifier.insert(Modifier::BOLD);
                    finish_frame(frame, mono);
                })
                .unwrap();
            let cell = &terminal.backend().buffer()[(0, 0)];
            assert_eq!(cell.symbol(), "x");
            assert!(cell.modifier.contains(Modifier::BOLD));
            assert_eq!(cell.modifier.contains(Modifier::REVERSED), mono);
            let colors = [cell.fg, cell.bg, cell.underline_color];
            assert_eq!(
                colors,
                if mono {
                    [Color::Reset; 3]
                } else {
                    [dracula::GREEN, dracula::PURPLE, dracula::RED]
                }
            );
        }
    }

    #[test]
    fn scapy_workspace_keeps_native_inspection_and_permissions() {
        let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_scapy_views());
        app.replace_source(
            r#"let pkt=(IP()/UDP(9000)/Raw("Hi")).build(); hexstr(pkt.slice_bytes(28,2))"#,
        );
        app.execute();
        assert_eq!(app.output().trim(), "48 69  Hi");
        assert!(app.inspector().contains("ttl"));
        assert!(!app.runtime.network_armed());
    }

    #[test]
    fn command_popup_selects_capture_view() {
        let mut app = UnifiedApp::new();

        app.open_command_popup();

        for c in "capture".chars() {
            assert!(app.handle_popup_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE,)));
        }

        assert!(app.handle_popup_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE,)));

        assert_eq!(app.view, View::Capture);
        assert_eq!(app.focus, 1);
        assert!(app.command_popup.is_none());
    }

    #[test]
    fn modal_editor_is_opt_in_and_focus_scoped() {
        let mut app = UnifiedApp::new();
        for c in "ix".chars() {
            app.editor_key(KeyCode::Char(c).into());
        }
        app.focus = 1;
        app.editor_key(KeyCode::F(11).into());
        assert_eq!(app.editor_mode.title(), " Script Editor ");
        app.focus = 0;
        app.editor_key(KeyCode::F(11).into());
        assert!(app.editor_mode.title().contains("NORMAL"));
        app.editor_key(KeyCode::Char('0').into());
        app.editor_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        app.editor_key(KeyCode::Char('q').into());
        app.editor_key(KeyCode::Enter.into());
        assert_eq!(app.source(), "ix");
        app.editor_key(KeyCode::Char('A').into());
        assert!(app.editor_mode.title().contains("INSERT"));
        app.editor_key(KeyCode::F(11).into());
        app.editor_key(KeyCode::Char('x').into());
        assert_eq!(app.source(), "ixx");
    }

    #[test]
    fn modal_editor_moves_and_edits_unicode_without_joining_lines() {
        let mut app = UnifiedApp::new();
        app.replace_source("猫🦀é\nسلام\n");
        app.editor_key(KeyCode::F(11).into());
        for c in "lx".chars() {
            app.editor_key(KeyCode::Char(c).into());
        }
        assert_eq!(app.source(), "猫é\nسلام\n");
        app.editor_key(KeyCode::Char('u').into());
        assert_eq!(app.source(), "猫🦀é\nسلام\n");
        for c in "0a界".chars() {
            app.editor_key(KeyCode::Char(c).into());
        }
        app.editor_key(KeyCode::Esc.into());
        assert_eq!(app.source(), "猫界🦀é\nسلام\n");
        for c in "$lx".chars() {
            app.editor_key(KeyCode::Char(c).into());
        }
        assert_eq!(app.editor.cursor(), tui_textarea::DataCursor(0, 4));
        for c in "j0hxjxhki!".chars() {
            app.editor_key(KeyCode::Char(c).into());
        }
        assert_eq!(app.source(), "猫界🦀é\n!لام\n");
    }

    #[test]
    fn completion_uses_character_position_on_the_current_line() {
        let mut app = UnifiedApp::new();
        app.editor
            .insert_str("// first line\nprint(\"سلام 世界\"); sniff_statu;");
        app.editor.move_cursor(tui_textarea::CursorMove::Back);
        app.completion();
        assert_eq!(
            app.source(),
            "// first line\nprint(\"سلام 世界\"); sniff_status;"
        );
    }

    #[test]
    fn completion_inserts_selected_candidate() {
        let mut app = UnifiedApp::new();

        let mut popup = crate::advanced_workspace::ChoicePopup::default();

        popup.replace_items(vec!["sniff_status".into()]);

        app.completion_popup = Some(popup);

        assert!(app.handle_popup_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE,)));

        assert_eq!(app.source(), "sniff_status");

        assert!(app.completion_popup.is_none());
    }

    #[test]
    fn protocol_tree_expands_decoded_fields() {
        let mut app = UnifiedApp::new();

        app.replace_source(
            r#"
            let pkt = (
                IP("192.0.2.1","192.0.2.2")
                / UDP(49152,9000)
                / Raw("Tree")
            ).build();
            "#,
        );

        app.execute();

        app.tree_mode = true;

        app.layer_index = 1;

        assert!(app.inspector().contains("[+] udp"));

        app.toggle_tree_layer();

        let tree = app.inspector();

        assert!(tree.contains("[-] udp"));

        assert!(tree.contains("dport"));

        app.toggle_tree_layer();

        assert!(app.inspector().contains("[+] udp"));
    }

    #[test]
    fn global_exit_is_not_trapped_by_popup() {
        let mut app = UnifiedApp::new();

        app.open_command_popup();

        assert!(!app.handle_popup_key(KeyEvent::new(KeyCode::F(10), KeyModifiers::NONE,)));
    }
}
