use super::*;
use rscapy_packet::{
    analysis::display::format_value,
    standard::{
        lifecycle::{PacketDifference, compare},
        unified,
    },
};
use rscapy_script::{interactive_runtime::InteractiveRuntime, native_packet::NativePacket};

#[derive(Default)]
pub(super) struct Editor {
    packet: Option<NativePacket>,
    capture: bool,
    pub(super) input: Option<String>,
    pub(super) diff: Option<PacketDifference>,
    pub(super) diff_top: usize,
    pub(super) comparing: bool,
}

impl DissectionPanel {
    pub(crate) fn open(
        runtime: &InteractiveRuntime,
        live: &crate::live_dashboard::Dashboard,
    ) -> Self {
        let packet = if live.visible {
            let Some(record) = live.inspection_record() else {
                return Self::new(Err("Select a saved record first".into()));
            };
            if record.captured_length < record.original_length {
                return Self::new(Ok(Dissection::raw(
                    &record.data,
                    "Truncated capture: raw bytes only (read-only)".into(),
                )));
            }
            match NativePacket::from_capture(record) {
                Ok(packet) => packet,
                Err(reason) => return Self::new(Ok(Dissection::raw(&record.data, reason))),
            }
        } else {
            match runtime.inspection_copy() {
                Ok(packet) => packet,
                Err(reason) => return Self::new(Err(reason)),
            }
        };
        if packet
            .metadata()
            .wirelen
            .is_some_and(|len| packet.original().len() < len as usize)
        {
            return Self::new(Ok(Dissection::raw(
                packet.bytes(),
                "Truncated capture: raw bytes only (read-only)".into(),
            )));
        }
        let mut panel = Self::new(Ok(Dissection::raw(&[], String::new())));
        panel.editor.packet = Some(packet);
        panel.editor.capture = live.visible;
        panel.refresh_packet();
        panel
    }

    fn refresh_packet(&mut self) {
        let Some(packet) = &self.editor.packet else {
            return;
        };
        let previous = self
            .data
            .fields
            .get(self.selected)
            .map(|field| (self.layer(self.selected), field.name.clone()));
        self.details.clear();
        self.data = match unified::inspect(packet.protocol(), packet.bytes()) {
            Ok((_, report)) => {
                let (data, sources) = Dissection::from_report_with_sources(packet.bytes(), &report);
                self.details = sources
                    .into_iter()
                    .map(|(layer, index)| {
                        let value = &report.layers[layer].fields[index].value;
                        (layer, format_value(value).chars().take(128).collect())
                    })
                    .collect();
                data
            }
            Err(reason) => Dissection::raw(packet.bytes(), reason),
        };
        self.editor.diff = Some(compare(packet.original(), packet.bytes(), 4096));
        self.editor.diff_top = 0;
        self.hex_top = 0;
        self.folded.clear();
        self.rebuild_rows();
        let index = previous
            .and_then(|(layer, name)| {
                self.data
                    .fields
                    .iter()
                    .enumerate()
                    .position(|(i, f)| self.layer(i) == layer && f.name == name)
            })
            .unwrap_or(0);
        self.select(index);
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent, runtime: &mut InteractiveRuntime) -> bool {
        if let Some(input) = &mut self.editor.input {
            match key.code {
                KeyCode::Esc => {
                    self.editor.input = None;
                    self.message.clear();
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) if c.is_ascii_digit() && input.len() < 39 => input.push(c),
                KeyCode::Enter => {
                    let value = input.parse::<u128>();
                    let layer = self.layer(self.selected);
                    let result = value
                        .map_err(|_| "Expected an unsigned decimal integer".to_string())
                        .and_then(|value| {
                            let field = self
                                .data
                                .fields
                                .get(self.selected)
                                .ok_or("No field selected")?;
                            self.editor
                                .packet
                                .as_mut()
                                .ok_or("Read-only record")?
                                .set_field(layer, &field.name, value)
                        });
                    self.editor.input = None;
                    match result {
                        Ok(()) => {
                            self.refresh_packet();
                            self.message = "Edited copy | d: compare | w: apply".into();
                        }
                        Err(error) => self.message = error,
                    }
                }
                _ => {}
            }
            return true;
        }
        if self.editor.comparing {
            let last = self
                .editor
                .diff
                .as_ref()
                .map_or(0, |diff| diff.differences.len().saturating_sub(1));
            let top = &mut self.editor.diff_top;
            match key.code {
                KeyCode::Esc | KeyCode::Char('d') => self.editor.comparing = false,
                KeyCode::Up => *top = top.saturating_sub(1),
                KeyCode::Down => *top = top.saturating_add(1).min(last),
                KeyCode::PageUp => *top = top.saturating_sub(self.hex_height),
                KeyCode::PageDown => *top = top.saturating_add(self.hex_height).min(last),
                KeyCode::Home => *top = 0,
                KeyCode::End => *top = last,
                _ => {}
            }
            return true;
        }
        if key.code == KeyCode::Esc {
            return false;
        }
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return true;
        }
        match key.code {
            KeyCode::Char('e') => {
                if self.editor.packet.is_none()
                    || self.data.fields.get(self.selected).is_none_or(|field| {
                        field.byte_range().is_none()
                            || self
                                .clicked
                                .is_some_and(|offset| !field.contains_byte(offset))
                    })
                {
                    self.message = "No mapped field selected".into();
                } else if self.folded.contains(&self.layer(self.selected)) {
                    self.message = "Expand the layer first".into();
                } else {
                    self.editor.input = Some(String::new());
                }
            }
            KeyCode::Char('d') if self.editor.diff.is_some() => self.editor.comparing = true,
            KeyCode::Char(c @ ('u' | 'r')) => {
                let changed = self.editor.packet.as_mut().is_some_and(|packet| {
                    if c == 'u' {
                        packet.undo()
                    } else {
                        packet.redo()
                    }
                });
                if changed {
                    self.refresh_packet();
                    self.message = "History updated | w: apply".into();
                } else {
                    self.message = "No history in this direction".into();
                }
            }
            KeyCode::Char('w') => {
                self.message = match &self.editor.packet {
                    Some(packet) => runtime
                        .apply_inspection_copy(packet.clone(), self.editor.capture)
                        .map_or_else(
                            |e| e,
                            |()| "Applied to workspace only; archive unchanged".into(),
                        ),
                    None => "Raw record is read-only".into(),
                };
            }
            _ => self.key(key),
        }
        true
    }

    pub(super) fn draw_diff(&self, frame: &mut Frame, area: Rect) {
        let Some(diff) = &self.editor.diff else {
            return;
        };
        let byte = |value: Option<u8>| value.map_or_else(|| "--".into(), |b| format!("{b:02x}"));
        let mut lines = vec![
            Line::from(format!(
                "{} changed positions | {} omitted",
                diff.changed_positions, diff.omitted
            )),
            Line::from("Offset     Original -> Current"),
        ];
        for change in diff
            .differences
            .iter()
            .skip(self.editor.diff_top)
            .take(usize::from(area.height))
        {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{:08x}   ", change.offset),
                    Style::default().fg(d::CYAN),
                ),
                Span::styled(byte(change.before), Style::default().fg(d::PINK)),
                Span::raw("       -> "),
                Span::styled(byte(change.after), Style::default().fg(d::GREEN)),
            ]));
        }
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Original vs working copy | Up/Down | d/Esc: return "),
            ),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_dashboard::Dashboard;
    use ratatui::{Terminal, backend::TestBackend};

    fn draw(panel: &mut DissectionPanel) -> String {
        let mut term = Terminal::new(TestBackend::new(180, 42)).unwrap();
        term.draw(|frame| panel.render(frame)).unwrap();
        term.backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    }
    fn press(panel: &mut DissectionPanel, rt: &mut InteractiveRuntime, keys: &str) {
        for c in keys.chars() {
            let code = match c {
                '\n' => KeyCode::Enter,
                '\x1b' => KeyCode::Esc,
                _ => KeyCode::Char(c),
            };
            assert!(panel.handle_key(KeyEvent::from(code), rt));
        }
    }
    fn session() -> (InteractiveRuntime, DissectionPanel) {
        let mut rt = InteractiveRuntime::new();
        let result = rt.submit(
            r#"let pkt=(IP("192.0.2.1","192.0.2.2")/UDP(51000,9000)/Raw("demo")).build();"#,
        );
        assert!(result.success, "{}", result.output);
        let panel = DissectionPanel::open(&rt, &Dashboard::default());
        (rt, panel)
    }
    #[test]
    fn layer_tree_matches_decoded_fields_and_reopens_on_byte_click() {
        let (mut rt, mut panel) = session();
        assert!(draw(&mut panel).contains("dport = 9000"));
        let port = panel
            .data
            .fields
            .iter()
            .position(|f| f.name == "dport")
            .unwrap();
        panel.select(port);
        assert_eq!(panel.layer(port), 1);
        press(&mut panel, &mut rt, "\n");
        let screen = draw(&mut panel);
        assert!(screen.contains("+ udp #1"));
        assert!(!screen.contains("dport ="));
        panel.hex_top = 0;
        let area = panel.byte_area;
        panel.click(Position::new(area.x + OFFSET_WIDTH as u16 + 18, area.y + 1));
        assert_eq!(panel.selected, port);
        assert!(draw(&mut panel).contains("dport = 9000"));
    }
    #[test]
    fn compare_undo_redo_and_apply_are_explicit() {
        let (mut rt, mut panel) = session();
        let before = panel.data.bytes.clone();
        panel.select(
            panel
                .data
                .fields
                .iter()
                .position(|f| f.name == "dport")
                .unwrap(),
        );
        press(&mut panel, &mut rt, "e9001\nd");
        assert_eq!(&panel.data.bytes[22..24], &9001u16.to_be_bytes());
        let screen = draw(&mut panel);
        assert!(
            screen.contains("00000017   28       -> 29"),
            "diff row missing"
        );
        press(&mut panel, &mut rt, "\x1bu");
        assert_eq!(panel.data.bytes, before);
        press(&mut panel, &mut rt, "r");
        assert_ne!(panel.data.bytes, before);
        assert_eq!(rt.inspection_copy().unwrap().bytes(), before);
        press(&mut panel, &mut rt, "w");
        let packet = rt.inspection_copy().unwrap();
        assert_eq!(packet.original(), before);
        assert_eq!(packet.get_field(1, "dport").unwrap(), 9001);
        assert!(packet.show().unwrap().contains("TRANSPORT_CHECKSUM_VALID"));
        assert!(!rt.network_armed());
    }
    #[test]
    fn invalid_and_cancelled_edits_do_not_commit() {
        let (mut rt, mut panel) = session();
        let before = panel.data.bytes.clone();
        panel.select(
            panel
                .data
                .fields
                .iter()
                .position(|f| f.name == "ttl")
                .unwrap(),
        );
        press(&mut panel, &mut rt, "e999\n");
        assert!(!panel.message.is_empty());
        assert_eq!(panel.data.bytes, before);
        press(&mut panel, &mut rt, "e33\x1b");
        assert_eq!(panel.data.bytes, before);
        press(&mut panel, &mut rt, "e33\n");
        assert_eq!(panel.data.bytes[8], 33);
        assert!(!panel.handle_key(KeyEvent::from(KeyCode::Esc), &mut rt));
        assert_eq!(rt.inspection_copy().unwrap().bytes(), before);
    }
}
