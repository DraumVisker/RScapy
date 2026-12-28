use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    widgets::{Paragraph, Wrap},
};
use std::path::Path;

pub(super) struct Dialog {
    formats: &'static [&'static str],
    selected: usize,
    path: String,
    status: String,
    saved: bool,
}

pub(crate) fn save(path: &Path, bytes: &[u8]) -> Result<String, String> {
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    rscapy_pcap::writer::write_report(&path, bytes)?;
    Ok(format!("Saved {}", path.display()))
}

impl Dialog {
    pub(super) fn new(formats: &'static [&'static str]) -> Self {
        Self {
            formats,
            selected: 0,
            path: String::new(),
            status: String::new(),
            saved: false,
        }
    }

    pub(super) fn key(
        &mut self,
        key: KeyEvent,
        render: impl FnOnce(&str) -> Result<Vec<u8>, String>,
    ) -> bool {
        if key.code == KeyCode::Esc || self.saved && key.code == KeyCode::Enter {
            return false;
        }
        if self.saved
            || key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return true;
        }
        self.status.clear();
        match key.code {
            KeyCode::Tab => self.selected = (self.selected + 1) % self.formats.len(),
            KeyCode::Backspace => {
                self.path.pop();
            }
            KeyCode::Char(c) if !c.is_control() && self.path.len() + c.len_utf8() <= 4096 => {
                self.path.push(c)
            }
            KeyCode::Enter => {
                let format = self.formats[self.selected];
                let path = Path::new(&self.path);
                if path.extension().and_then(|s| s.to_str()) != Some(format) {
                    self.status = format!("Enter a filename ending in .{format}");
                } else {
                    match render(format).and_then(|bytes| save(path, &bytes)) {
                        Ok(message) => {
                            self.saved = true;
                            self.status = message;
                        }
                        Err(error) => self.status = format!("Export failed: {error}"),
                    }
                }
            }
            _ => {}
        }
        true
    }

    pub(super) fn draw(&self, frame: &mut Frame) {
        let title = if self.saved {
            "Enter or Esc: return"
        } else {
            "Tab: format | Enter: save | Esc: cancel"
        };
        let content = if self.saved {
            self.status.clone()
        } else {
            format!(
                "{}\nPath including filename (.{}), existing directory:\n{}_",
                self.status, self.formats[self.selected], self.path
            )
        };
        let area = frame.area();
        let offset = content
            .lines()
            .map(|line| {
                ratatui::text::Line::from(line)
                    .width()
                    .div_ceil(usize::from(area.width.max(1)))
                    .max(1)
            })
            .sum::<usize>()
            .saturating_sub(usize::from(area.height.saturating_sub(2)));
        let body = Paragraph::new(content)
            .style(crate::dracula::chrome())
            .wrap(Wrap { trim: false });
        frame.render_widget(Paragraph::new(format!("Export .{} | {title}\nSensitive data may be included. Existing files are protected.", self.formats[self.selected])).style(crate::dracula::title_style()), area);
        frame.render_widget(
            body.scroll((offset as u16, 0)),
            ratatui::layout::Rect::new(
                area.x,
                area.y + 2,
                area.width,
                area.height.saturating_sub(2),
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chooser_protects_files_and_reports_absolute_destinations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a b.svg");
        let mut dialog = Dialog::new(&["dot", "svg"]);
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        dialog.key(key(KeyCode::Tab), |_| unreachable!());
        for c in path.to_str().unwrap().chars() {
            dialog.key(key(KeyCode::Char(c)), |_| unreachable!());
        }
        dialog.key(key(KeyCode::Enter), |fmt| {
            assert_eq!(fmt, "svg");
            Ok(b"snapshot".to_vec())
        });
        assert_eq!(dialog.status, format!("Saved {}", path.display()));
        assert!(save(&path, b"other").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"snapshot");
        assert!(save(&dir.path().join("missing/file.svg"), b"test").is_err());
    }
}
