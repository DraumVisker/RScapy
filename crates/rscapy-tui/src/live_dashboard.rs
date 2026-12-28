mod charts;
mod history;
mod packets;
#[cfg(test)]
mod tests;

use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    widgets::{Paragraph, Wrap},
};

use charts::WINDOWS;
use packets::Packets;
use rscapy_pcap::{
    continuous::{self, CaptureConfig, CapturePolicy, CaptureState, ContinuousCapture},
    metrics::LiveMetrics,
};

use rscapy_script::interactive_runtime::InteractiveRuntime;

use crate::dracula;

fn navigate(key: KeyCode, index: usize, last: usize) -> usize {
    match key {
        KeyCode::Up => index.saturating_sub(1),
        KeyCode::Down => index.saturating_add(1).min(last),
        KeyCode::PageUp => index.saturating_sub(10),
        KeyCode::PageDown => index.saturating_add(10).min(last),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => index,
    }
}

#[derive(Default)]
pub struct Dashboard {
    pub visible: bool,
    pub capture: Option<ContinuousCapture>,
    pub devices: Vec<String>,
    device: usize,
    defaults_loaded: bool,
    device_edited: bool,
    filter_edited: bool,
    filter: String,
    output: String,
    settings: bool,
    field: usize,
    limits: [String; 4],
    packets: Packets,
    history: Option<history::History>,
    editing: Option<String>,
    metrics: Option<LiveMetrics>,
    window: usize,
    frozen: bool,
    raw_offset: usize,
    raw: bool,
    message: String,
}

impl Dashboard {
    pub(crate) fn inspection_record(&self) -> Option<&rscapy_pcap::reader::CaptureRecord> {
        if self.settings || self.editing.is_some() {
            return None;
        }
        let row = match &self.history {
            Some(history) => history.current.as_ref(),
            None => self.packets.current(),
        }?;
        Some(row.record.as_ref())
    }

    pub fn toggle(&mut self) {
        self.visible = !self.visible;
    }

    pub fn configure(&mut self) {
        self.visible = true;

        if self.active() {
            self.message = "Stop the active capture before reconfiguration".into();
            return;
        }

        self.history = None;
        self.settings = true;
        self.defaults_loaded = false;
        self.device_edited = false;
        self.filter_edited = false;
        self.devices.clear();
        self.field = 0;
        self.editing = None;
        self.raw = false;
        self.message.clear();

        match continuous::interfaces() {
            Ok(devices) => {
                self.devices = devices;
                self.device = 0;
            }

            Err(error) => {
                self.message = error;
            }
        }

        if self.output.is_empty() {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();

            self.output = format!(".local/captures/capture-{stamp}.pcapng");
        }
    }

    pub fn active(&self) -> bool {
        self.capture
            .as_ref()
            .and_then(|capture| capture.statistics().ok())
            .is_some_and(|stats| {
                matches!(
                    stats.state,
                    CaptureState::Starting | CaptureState::Running | CaptureState::Stopping
                )
            })
    }

    pub fn stop(&self) {
        if let Some(capture) = &self.capture {
            capture.stop();
        }
    }

    pub fn tick(&mut self) {
        if let Some(capture) = self.capture.as_mut() {
            if let Err(error) = capture.reap() {
                self.message = error;
            }

            if !self.visible || self.settings {
                return;
            }
            if let Some(history) = &mut self.history {
                match history.poll() {
                    Ok(true) => {
                        self.message = format!("Archive snapshot: {} packets", history.total)
                    }
                    Ok(false) => {}
                    Err(e) => {
                        self.history = None;
                        self.raw = false;
                        self.message = e;
                    }
                }
            }
            if !self.frozen {
                match capture.metrics() {
                    Ok(metrics) => self.metrics = Some(metrics),
                    Err(error) => {
                        self.metrics = None;
                        self.message = error;
                    }
                }
            }
            if !self.packets.paused && !self.packets.marked_only && !self.raw {
                match capture.recent() {
                    Ok(rows) => self.packets.refresh(rows),
                    Err(error) => self.message = error,
                }
            }
        }
    }

    pub fn status(&self) -> String {
        let Some(capture) = &self.capture else {
            return "Capture idle".into();
        };

        let Ok(stats) = capture.statistics() else {
            return "Capture state failed".into();
        };

        let label = match stats.state {
            CaptureState::Starting => "STARTING",
            CaptureState::Running => "LIVE",
            CaptureState::Stopping => "STOPPING",
            CaptureState::Completed => "COMPLETED",
            CaptureState::Failed => "FAILED",
        };

        let mode = if self.visible { "FG" } else { "BG" };

        format!(
            "{label} {mode} | {} | RX:{} | Saved:{} | Truncated:{} | Drops:{} | Stalls:{}",
            capture.config().interface,
            stats.packets,
            stats.saved_packets,
            stats.truncated,
            stats
                .kernel_dropped
                .map_or_else(|| "?".into(), |n| n.to_string()),
            stats.queue_stalls,
        )
    }

    fn apply_defaults(&mut self, iface: &str, filter: &str) -> bool {
        let mut changed = false;
        if !self.device_edited {
            let index = if iface.is_empty() {
                0
            } else {
                self.devices
                    .iter()
                    .position(|name| name == iface)
                    .unwrap_or(self.devices.len())
            };
            changed = self.device != index;
            self.device = index;
        }
        if !self.filter_edited && self.filter != filter {
            self.filter = filter.to_owned();
            changed = true;
        }
        self.defaults_loaded = true;
        changed
    }

    fn start(&mut self, runtime: &mut InteractiveRuntime) -> Result<(), String> {
        if self.active() {
            return Err("Capture already active".into());
        }

        if runtime.capture_job_status() != "Idle" {
            return Err("Collect existing scripted capture first".into());
        }

        if !runtime.network_armed() {
            return Err("Press F12 before starting capture".into());
        }

        let settings = runtime.config().snapshot();
        if self.apply_defaults(&settings.iface, &settings.filter) {
            return Err(
                "Capture defaults changed; review the interface and BPF before starting".into(),
            );
        }
        let mut policy = self.policy()?;
        policy.snaplen = u32::try_from(settings.snaplen).map_err(|_| "Invalid snapshot length")?;
        policy.validate()?;
        let interface = self
            .devices
            .get(self.device)
            .cloned()
            .ok_or("Select an interface")?;

        let output = PathBuf::from(&self.output);

        if let Some(parent) = output.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        if !runtime.consume_capture_permission() {
            return Err("Press F12 again to authorize a new capture".into());
        }
        let capture = ContinuousCapture::start_configured(
            CaptureConfig {
                interface,
                filter: self.filter.clone(),
                output,
            },
            policy,
            settings.monitor,
            settings.timeout_ms,
        )?;

        self.capture = Some(capture);
        // A new archive cannot reuse the previous file name.
        self.output.clear();
        self.packets = Packets::default();
        self.metrics = None;
        self.frozen = false;
        self.raw = false;
        self.settings = false;
        self.message.clear();

        Ok(())
    }

    fn policy(&self) -> Result<CapturePolicy, String> {
        fn limit<T: std::str::FromStr + Default + PartialEq>(
            text: &str,
            name: &str,
        ) -> Result<Option<T>, String> {
            if text.is_empty() {
                return Ok(None);
            }
            text.parse::<T>()
                .ok()
                .filter(|n| *n != T::default())
                .map(Some)
                .ok_or_else(|| format!("{name}: expected a positive integer or blank"))
        }
        let mut policy = CapturePolicy::default();
        policy.archive.max_bytes = limit(&self.limits[0], "Max bytes")?;
        policy.archive.rotate_bytes = limit(&self.limits[1], "Rotate bytes")?;
        policy.archive.rotate_packets = limit(&self.limits[2], "Rotate packets")?;
        policy.archive.max_files = limit(&self.limits[3], "Max files")?;
        policy.archive.validate()?;
        Ok(policy)
    }

    fn export(&self, directory: &Path, csv: bool) -> Result<PathBuf, String> {
        let metrics = self
            .metrics
            .as_ref()
            .ok_or("No metrics snapshot available")?;
        let (ext, data) = if csv {
            ("csv", metrics.csv())
        } else {
            ("json", metrics.json())
        };
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = directory.join(format!("metrics-{stamp}.{ext}"));
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|e| e.to_string())?;
        file.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
        Ok(path)
    }

    pub fn input(&mut self, key: KeyEvent, runtime: &mut InteractiveRuntime) -> bool {
        if !self.visible {
            return false;
        }

        if self.settings && !self.defaults_loaded {
            let settings = runtime.config().snapshot();
            self.apply_defaults(&settings.iface, &settings.filter);
            if key.code == KeyCode::Enter {
                self.message = "Review capture defaults before starting".into();
                return true;
            }
        }
        match key.code {
            KeyCode::F(10) => return false,

            KeyCode::F(12) => {
                if runtime.network_armed() {
                    runtime.revoke_network();
                } else {
                    runtime.arm_network();
                    if self.active() {
                        runtime.restrict_to_background_send();
                    }
                }
            }

            KeyCode::Esc => {
                self.message.clear();
                if self.editing.take().is_some() {
                    return true;
                } else if self.raw {
                    self.history = None;
                    self.raw = false;
                } else if self.settings {
                    self.settings = false;
                } else {
                    self.visible = false;
                }
            }

            KeyCode::Char(c)
                if c.eq_ignore_ascii_case(&char::from(120))
                    && key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                self.stop();
            }

            _ if self.editing.is_some() => {
                if let Some(mut text) = self.editing.take() {
                    self.message.clear();
                    match key.code {
                        KeyCode::Enter => match self.packets.filter(&text) {
                            Ok(()) => return true,
                            Err(error) => self.message = error,
                        },
                        KeyCode::Backspace => {
                            text.pop();
                        }
                        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            text.clear()
                        }
                        KeyCode::Char(c)
                            if (c.is_ascii_graphic() || c == ' ')
                                && text.len() < 128
                                && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                        {
                            text.push(c);
                        }
                        _ => {}
                    }
                    self.editing = Some(text);
                }
            }
            _ if self.settings => match key.code {
                KeyCode::Tab => self.field = (self.field + 1) % 7,
                KeyCode::BackTab => self.field = (self.field + 6) % 7,

                KeyCode::Up if self.field == 0 => {
                    self.device_edited = true;
                    self.device = self.device.saturating_sub(1);
                }

                KeyCode::Down if self.field == 0 => {
                    self.device_edited = true;
                    self.device = (self.device + 1).min(self.devices.len().saturating_sub(1));
                }

                KeyCode::Enter => {
                    if let Err(error) = self.start(runtime) {
                        self.message = error;
                    }
                }

                KeyCode::Backspace => {
                    if self.field == 1 {
                        self.filter_edited = true;
                        self.filter.pop();
                    } else if self.field == 2 {
                        self.output.pop();
                    } else if self.field >= 3 {
                        self.limits[self.field - 3].pop();
                    }
                }

                KeyCode::Char(c)
                    if !c.is_control() && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    let value = match self.field {
                        1 => {
                            self.filter_edited = true;
                            Some(&mut self.filter)
                        }
                        2 => Some(&mut self.output),
                        3..=6 => Some(&mut self.limits[self.field - 3]),
                        _ => None,
                    };

                    if let Some(value) = value
                        && value.len() < 1024
                    {
                        value.push(c);
                    }
                }

                _ => {}
            },

            KeyCode::Char('s' | 'S') => self.configure(),
            KeyCode::Char('h') if !self.raw => {
                match self
                    .capture
                    .as_ref()
                    .ok_or_else(|| "No recording".to_string())
                    .and_then(history::History::open)
                {
                    Ok(history) => {
                        self.history = Some(history);
                        self.raw = true;
                        self.raw_offset = 0;
                        self.message = "Indexing saved packets…".into();
                    }
                    Err(e) => self.message = e,
                }
            }
            _ if self.history.is_some() => {
                let history = self.history.as_mut().unwrap();
                if let Some(row) = &history.current
                    && key.code == KeyCode::Enter
                {
                    self.message = match runtime.inspect_live_record(&row.record) {
                        Ok(()) => format!("Packet #{} copied to selected_packet", row.sequence),
                        Err(e) => format!("Selection unchanged: {e}"),
                    };
                } else if matches!(key.code, KeyCode::Up | KeyCode::Down) {
                    let last = history
                        .current
                        .as_ref()
                        .map_or(0, |r| r.record.data.len().saturating_sub(1) / 16);
                    self.raw_offset = navigate(key.code, self.raw_offset, last);
                } else {
                    match history.navigate(key.code) {
                        Ok(true) => {
                            self.raw_offset = 0;
                            self.message = "Reading archive…".into();
                        }
                        Ok(false) => {}
                        Err(e) => self.message = e,
                    }
                }
            }
            _ if self.raw => {
                let last = self
                    .packets
                    .current()
                    .map_or(0, |row| row.record.data.len().saturating_sub(1) / 16);
                self.raw_offset = navigate(key.code, self.raw_offset, last);
            }
            KeyCode::Up
            | KeyCode::Down
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::PageUp
            | KeyCode::PageDown => {
                let p = &mut self.packets;
                p.paused = true;
                p.selected = navigate(key.code, p.selected, p.rows.len().saturating_sub(1));
            }
            KeyCode::Char('/') => {
                self.message.clear();
                self.editing = Some(self.packets.expression.clone());
            }
            KeyCode::Char('b') => self.message = self.packets.mark().err().unwrap_or_default(),
            KeyCode::Char('B') => self.packets.toggle_marks(),
            KeyCode::Char('+' | '=' | ']') => {
                self.window = (self.window + 1).min(WINDOWS.len() - 1)
            }
            KeyCode::Char('-' | '[') => self.window = self.window.saturating_sub(1),
            KeyCode::Char('f') if self.metrics.is_some() => self.frozen = !self.frozen,
            KeyCode::Char(c @ ('j' | 'c')) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.message = match self.export(Path::new(".local/captures"), c == 'c') {
                    Ok(path) => format!("Saved {}", path.display()),
                    Err(error) => format!("Export: {error}"),
                };
            }

            KeyCode::Enter => {
                if let Some(entry) = self.packets.current() {
                    self.raw = true;
                    self.raw_offset = 0;

                    self.message = runtime
                        .inspect_live_record(&entry.record)
                        .err()
                        .unwrap_or_else(|| {
                            "Selected packet available as selected_packet in Editor".into()
                        });
                    self.packets.paused = true;
                }
            }

            KeyCode::Char(' ') => self.packets.paused = !self.packets.paused,

            _ => {}
        }

        true
    }

    pub fn render(&self, frame: &mut Frame, armed: bool) {
        let area = frame.area();

        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(4),
                Constraint::Length(if area.height >= 20 { 6 } else { 4 }),
            ])
            .split(area);

        let status = self.status();

        let color = if status.contains("FAILED") {
            dracula::RED
        } else if self.active() {
            dracula::GREEN
        } else {
            dracula::CYAN
        };

        frame.render_widget(
            Paragraph::new(status)
                .style(Style::default().fg(color).add_modifier(Modifier::BOLD))
                .block(dracula::panel(" Live Capture Dashboard ", color)),
            sections[0],
        );

        let mut lines = Vec::new();

        if self.settings {
            lines.push(format!(
                "Interface: {} {}",
                if self.field == 0 { ">" } else { " " },
                if !self.defaults_loaded {
                    "Press a key to load defaults"
                } else {
                    self.devices
                        .get(self.device)
                        .map(String::as_str)
                        .unwrap_or("Interface unavailable; use Up/Down")
                },
            ));

            lines.push(format!(
                "Capture BPF: {} {}",
                if self.field == 1 { ">" } else { " " },
                if self.defaults_loaded {
                    self.filter.as_str()
                } else {
                    ""
                },
            ));

            lines.push(format!(
                "Output: {} {}",
                if self.field == 2 { ">" } else { " " },
                self.output,
            ));

            for (i, label) in [
                "Max archive bytes",
                "Rotate bytes/file",
                "Rotate packets/file",
                "Max files",
            ]
            .iter()
            .enumerate()
            {
                lines.push(format!(
                    "{label}: {} {}",
                    if self.field == i + 3 { ">" } else { " " },
                    self.limits[i]
                ));
            }
            lines.push("Blank = unlimited. Byte limits include PCAPNG overhead.".into());
            lines.push("Empty BPF captures all delivered frames. Use a new output path.".into());

            lines.push(
                if armed {
                    "Network permission: ARMED"
                } else {
                    "Network permission: OFFLINE (F12 to arm)"
                }
                .into(),
            );
        } else if self.raw {
            let entry = match &self.history {
                Some(history) => history.current.as_ref(),
                None => self.packets.current(),
            };
            if let Some(entry) = entry {
                let record = &entry.record;

                lines.push(format!(
                    "Packet #{} | Captured:{} | Original:{} | DLT:{}",
                    entry.sequence,
                    record.captured_length,
                    record.original_length,
                    record.link_type,
                ));

                for (offset, chunk) in record
                    .data
                    .chunks(16)
                    .enumerate()
                    .skip(self.raw_offset)
                    .take(usize::from(sections[1].height.saturating_sub(3)))
                {
                    lines.push(format!(
                        "{:08x}  {}",
                        offset * 16,
                        chunk
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ));
                }
            }
        } else {
            let height = usize::from(sections[1].height.saturating_sub(2));
            let width = usize::from(sections[1].width.saturating_sub(2));
            let p = &self.packets;
            if let Some(capture) = &self.capture
                && let Ok(stats) = capture.statistics()
            {
                if let Some(error) = stats.error {
                    lines.push(format!("ERROR: {error}"));
                }
                if height >= 8 {
                    let elapsed = stats.elapsed.as_secs_f64();
                    lines.push(format!(
                        "{elapsed:.1}s | Avg {:.1} pkt/s {:.1} KiB/s | Archive {} B / {} files: {}",
                        stats.packets as f64 / elapsed.max(0.001),
                        stats.bytes as f64 / elapsed.max(0.001) / 1024.0,
                        stats.archive_bytes,
                        stats.archive_files,
                        capture.config().output.display()
                    ));
                }
            }
            if let Some(m) = &self.metrics
                && height >= 6
            {
                let window = WINDOWS[self.window];
                let rates = &m.seconds[m.seconds.len().saturating_sub(window)..];
                let (packets, bytes): (Vec<_>, Vec<_>) =
                    rates.iter().map(|rate| (rate.packets, rate.bytes)).unzip();
                lines.push(format!(
                    "{} {window}s | last partial | All: {} pkt {} B | min/max {} / {} B",
                    if self.frozen { "FROZEN" } else { "Rates" },
                    m.packets,
                    m.bytes,
                    m.min_len,
                    m.max_len
                ));
                lines.push(charts::chart("pkt/s", &packets, width));
                lines.push(charts::chart("B/s", &bytes, width));
                if height >= 10 {
                    lines.push(charts::distribution(&m.histogram));
                }
            }
            lines.push(format!(
                "{} {} | {}/{} | Display: {}",
                if p.marked_only { "Bookmarks" } else { "Recent" },
                if p.paused {
                    "PAUSED"
                } else if p.marked_only {
                    ""
                } else {
                    "FOLLOW"
                },
                p.selected + usize::from(!p.rows.is_empty()),
                p.rows.len(),
                if p.expression.is_empty() {
                    "all"
                } else {
                    &p.expression
                }
            ));
            if height > lines.len() + 1 {
                lines.push("   No.       Timestamp          Captured Original  DLT".into());
            }
            if p.rows.is_empty() {
                lines.push(
                    if self.capture.is_none() {
                        "Press s to configure capture"
                    } else if p.marked_only {
                        "No matching bookmarks"
                    } else {
                        "No matching recent packets"
                    }
                    .into(),
                );
            }
            let capacity = height.saturating_sub(lines.len());
            let first = p
                .selected
                .saturating_sub(capacity / 2)
                .min(p.rows.len().saturating_sub(capacity));
            for (index, entry) in p.rows.iter().enumerate().skip(first).take(capacity) {
                let record = &entry.record;

                lines.push(format!(
                    "{}{} {:<9} {}.{:06} {:>8} {:>8} {:>4} {}",
                    if index == p.selected { ">" } else { " " },
                    if p.is_marked(entry.sequence) {
                        "*"
                    } else {
                        " "
                    },
                    entry.sequence,
                    record.seconds,
                    record.microseconds,
                    record.captured_length,
                    record.original_length,
                    record.link_type,
                    if record.captured_length < record.original_length {
                        "TRUNCATED"
                    } else {
                        ""
                    },
                ));
            }
        }

        let scroll = if self.settings {
            (self.field as u16 + 1).saturating_sub(sections[1].height.saturating_sub(2))
        } else {
            0
        };
        let lines: Vec<ratatui::text::Line> = lines
            .into_iter()
            .map(|line| {
                let style = if line.starts_with('>') {
                    dracula::surface()
                        .bg(dracula::CURRENT_LINE)
                        .fg(dracula::YELLOW)
                } else if line.starts_with("pkt/s") {
                    dracula::surface().fg(dracula::GREEN)
                } else if line.starts_with("B/s") {
                    dracula::surface().fg(dracula::CYAN)
                } else if line.starts_with("ERROR:") {
                    dracula::surface().fg(dracula::RED)
                } else {
                    dracula::surface()
                };
                ratatui::text::Line::styled(line, style)
            })
            .collect();
        frame.render_widget(
            Paragraph::new(lines)
                .scroll((scroll, 0))
                .style(dracula::surface())
                .block(dracula::panel(" Capture Workspace ", dracula::PURPLE)),
            sections[1],
        );

        let controls = if let Some(text) = &self.editing {
            // Filter input is ASCII; keep the insertion point visible on narrow screens.
            let available = usize::from(sections[2].width.saturating_sub(17));
            let text = &text[text.len().saturating_sub(available)..];
            format!(
                "Display only: {text}_\n{}\nSpace = AND: len>=64 cap<128 dlt=1 seq!=3 truncated\nEnter apply | Ctrl+U clear | Esc cancel",
                self.message
            )
        } else if self.settings {
            format!(
                "{}\nTab/BackTab field | Up/Down interface | F12 arm | Enter start | Esc back",
                self.message
            )
        } else if self.history.is_some() {
            format!(
                "{}\nHistory: ←/→ packet | PgUp/Dn ±100 | Home/End | ↑↓ bytes | Enter copy | Esc back",
                self.message
            )
        } else if self.raw {
            format!(
                "{}\nUp/Down PgUp/PgDn Home/End scroll | Esc back | Ctrl+X stop",
                self.message
            )
        } else {
            format!(
                "{}\nh history | s settings | Space pause rows | Enter inspect | Ctrl+X stop | Esc background\n↑↓ PgUp/Dn Home/End select | / filter | b mark | B bookmarks\n-/+ window | f freeze charts | j JSON / c CSV (full metrics)",
                self.message
            )
        };
        frame.render_widget(
            Paragraph::new(controls.trim_start_matches('\n'))
                .wrap(Wrap { trim: false })
                .style(dracula::surface())
                .block(dracula::panel(" Controls ", dracula::CYAN)),
            sections[2],
        );
    }
}
