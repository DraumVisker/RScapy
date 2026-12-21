use std::collections::VecDeque;
use std::path::PathBuf;

use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders};
use tui_textarea::TextArea;

use rscapy_script::evaluator::ScriptEngine;
use rscapy_shell::{persistence, workspace::Workspace};

use crate::{hexview, views};

const MAX_OUTPUT: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Editor,
    History,
    Help,
    Inspector,
}

pub struct App {
    pub editor: TextArea<'static>,
    pub workspace: Workspace,
    pub history: Vec<String>,
    pub output: VecDeque<String>,
    pub view: View,
    pub glance: bool,
    pub exit: bool,
    pub history_index: usize,
    pub selected_variable: usize,
    pub output_scroll: u16,
    pub status: String,
    pub dirty: bool,

    history_path: PathBuf,
    session_path: PathBuf,
    draft: Option<String>,
    script: ScriptEngine,
}

fn make_editor(code: &str) -> TextArea<'static> {
    let lines = if code.is_empty() {
        vec![String::new()]
    } else {
        code.split(
            "
",
        )
        .map(String::from)
        .collect()
    };

    let mut editor = TextArea::new(lines);

    editor.set_block(
        Block::default()
            .borders(Borders::ALL)
            .title(" CODE EDITOR "),
    );

    editor.set_line_number_style(Style::default().fg(Color::DarkGray));

    editor.set_cursor_line_style(Style::default().bg(Color::Rgb(27, 38, 52)));

    editor.set_cursor_style(Style::default().add_modifier(Modifier::REVERSED));

    editor
}

impl App {
    pub fn new() -> std::io::Result<Self> {
        let directory = persistence::state_directory()?;
        let history_path = directory.join("tui-history.json");
        let session_path = persistence::session_path("default")?;

        let workspace = if session_path.try_exists()? {
            persistence::load(&session_path)?
        } else {
            Workspace::default()
        };

        let history = views::load_history(&history_path)?;
        let history_index = history.len();

        let mut output = VecDeque::new();

        output.push_back("RScapy Interactive Workbench".into());
        output.push_back("F1 Help | F5 Execute | F10 Exit".into());
        output.push_back(format!("Restored {} variables", workspace.variables.len()));

        Ok(Self {
            editor: make_editor(""),
            workspace,
            history,
            output,
            view: View::Editor,
            glance: true,
            exit: false,
            history_index,
            selected_variable: 0,
            output_scroll: 0,
            status: "Ready | Offline".into(),
            dirty: false,
            history_path,
            session_path,
            draft: None,
            script: ScriptEngine::new(),
        })
    }

    pub fn code(&self) -> String {
        self.editor.lines().join(
            "
",
        )
    }

    pub fn set_code(&mut self, code: &str) {
        self.editor = make_editor(code);
    }

    pub fn log(&mut self, message: impl Into<String>) {
        let message = message.into();

        for line in message.lines() {
            let safe: String = line
                .chars()
                .filter(|character| !character.is_control())
                .take(4096)
                .collect();

            self.output.push_back(safe);
        }

        while self.output.len() > MAX_OUTPUT {
            self.output.pop_front();
        }

        self.output_scroll = 0;
    }

    pub fn previous_history(&mut self) {
        if self.history.is_empty() {
            return;
        }

        if self.history_index == self.history.len() {
            self.draft = Some(self.code());
        }

        self.history_index = self.history_index.saturating_sub(1);

        if let Some(code) = self.history.get(self.history_index).cloned() {
            self.set_code(&code);
        }
    }

    pub fn next_history(&mut self) {
        self.history_index = (self.history_index + 1).min(self.history.len());

        if let Some(code) = self.history.get(self.history_index).cloned() {
            self.set_code(&code);
        } else if let Some(draft) = self.draft.take() {
            self.set_code(&draft);
        }
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.workspace
            .variables
            .keys()
            .nth(self.selected_variable)
            .map(String::as_str)
    }

    pub fn selected_hex(&self) -> String {
        if let Some(name) = self.selected_name()
            && let Some(data) = self.workspace.variables.get(name)
        {
            return hexview::render(data);
        }

        "No binary variable selected".into()
    }

    pub fn next_variable(&mut self) {
        let count = self.workspace.variables.len();

        if count > 0 {
            self.selected_variable = (self.selected_variable + 1) % count;
        }
    }

    pub fn save(&mut self) {
        match persistence::save(&self.session_path, &self.workspace) {
            Ok(()) => {
                self.dirty = false;
                self.status = "Workspace saved".into();
                self.log("Workspace saved");
            }

            Err(error) => {
                self.status = "Save failed".into();
                self.log(format!("Error: {error}"));
            }
        }
    }

    pub fn restore(&mut self) {
        match persistence::load(&self.session_path) {
            Ok(workspace) => {
                self.workspace = workspace;
                self.script = ScriptEngine::new();
                self.selected_variable = 0;
                self.dirty = false;
                self.status = "Workspace restored".into();
                self.log("Workspace restored");
            }

            Err(error) => {
                self.log(format!("Restore failed: {error}"));
            }
        }
    }

    pub fn execute(&mut self) {
        let code = self.code();
        let code = code.trim();

        if code.is_empty() {
            return;
        }

        if code.len() > views::MAX_BLOCK_SIZE {
            self.log("Error: Code block exceeds 64 KiB");
            return;
        }

        views::push_history(&mut self.history, code.into());

        self.history_index = self.history.len();
        self.draft = None;

        if let Err(error) = views::save_history(&self.history_path, &self.history) {
            self.log(format!("History save failed: {error}"));
        }

        self.workspace.commands = self.workspace.commands.saturating_add(1);

        self.dirty = true;

        let result = self.evaluate(code);

        match result {
            Ok(message) => {
                self.status = "Execution completed".into();
                self.log(message);
            }

            Err(error) => {
                self.workspace.errors = self.workspace.errors.saturating_add(1);

                self.status = "Execution failed".into();
                self.log(format!("Error: {error}"));
            }
        }
    }

    fn evaluate(&mut self, code: &str) -> Result<String, String> {
        if rscapy_shell::commands::is_command(code) {
            let result = rscapy_shell::commands::execute(&mut self.workspace, code);

            if result.is_ok() {
                self.selected_variable = 0;
            }

            if result.is_ok()
                && let Some(("unset", name)) = code.split_once(char::is_whitespace)
            {
                self.script.unset(name.trim());
            }

            return result;
        }

        for (name, data) in &self.workspace.variables {
            self.script.set_bytes(name, data.clone());
        }

        let code = code.strip_prefix("eval ").unwrap_or(code);

        self.script.eval(code).map(|value| value.to_string())
    }
}
