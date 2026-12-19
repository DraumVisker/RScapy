use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::{App, View};

const ORANGE: Color = Color::Rgb(239, 166, 108);
const GREEN: Color = Color::Rgb(98, 216, 173);
const BLUE: Color = Color::Rgb(136, 182, 232);

pub fn draw(frame: &mut Frame, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let header = Line::from(vec![
        Span::styled(
            " RSCAPY ",
            Style::default().fg(ORANGE).add_modifier(Modifier::BOLD),
        ),
        Span::raw(env!("CARGO_PKG_VERSION")),
        Span::styled(
            "  |  INTERACTIVE WORKBENCH  |  OFFLINE ",
            Style::default().fg(GREEN),
        ),
    ]);

    frame.render_widget(
        Paragraph::new(header).block(Block::default().borders(Borders::ALL)),
        rows[0],
    );

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(if app.glance {
            [Constraint::Percentage(70), Constraint::Percentage(30)]
        } else {
            [Constraint::Percentage(100), Constraint::Percentage(0)]
        })
        .split(rows[1]);

    let panels = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(main[0]);

    match app.view {
        View::Editor => {
            frame.render_widget(&app.editor, panels[0]);
        }

        View::Help => {
            let help = [
                "F1       Help / Editor",
                "F2       Block history",
                "F3       Toggle Glance",
                "F4       Hex inspector",
                "F5       Execute code block",
                "F6       Next variable",
                "F7       Save workspace",
                "F8       Restore workspace",
                "F9       Clear editor",
                "F10      Exit",
                "Alt-Up   Previous history",
                "Alt-Down Next history",
                "Enter    Insert newline",
                "PgUp/Dn  Output scrolling",
                "",
                "Examples:",
                "let packet 45 00 00 3c 12 34",
                "checksum packet",
                "hex packet",
                "40 + 2",
            ]
            .join(
                "
",
            );

            frame.render_widget(
                Paragraph::new(help).block(Block::default().borders(Borders::ALL).title(" HELP ")),
                panels[0],
            );
        }

        View::History => {
            let start = app.history_index.saturating_sub(6);

            let lines: Vec<Line> = app
                .history
                .iter()
                .enumerate()
                .skip(start)
                .take(13)
                .map(|(index, block)| {
                    let first = block.lines().next().unwrap_or_default();

                    let style = if index == app.history_index {
                        Style::default().fg(Color::Black).bg(BLUE)
                    } else {
                        Style::default().fg(Color::White)
                    };

                    Line::styled(
                        format!(
                            "{:04} | {} [{} lines]",
                            index + 1,
                            first,
                            block.lines().count(),
                        ),
                        style,
                    )
                })
                .collect();

            frame.render_widget(
                Paragraph::new(lines).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" HISTORY | Enter: load block "),
                ),
                panels[0],
            );
        }

        View::Inspector => {
            frame.render_widget(
                Paragraph::new(app.selected_hex())
                    .style(Style::default().fg(BLUE))
                    .block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(" HEX INSPECTOR "),
                    ),
                panels[0],
            );
        }
    }

    let visible = panels[1].height.saturating_sub(2) as usize;

    let start = app
        .output
        .len()
        .saturating_sub(visible)
        .saturating_sub(usize::from(app.output_scroll));

    let output: Vec<Line> = app
        .output
        .iter()
        .skip(start)
        .take(visible)
        .map(|line| {
            let color = if line.starts_with("Error") {
                Color::LightRed
            } else {
                GREEN
            };

            Line::styled(line.clone(), Style::default().fg(color))
        })
        .collect();

    frame.render_widget(
        Paragraph::new(output).block(Block::default().borders(Borders::ALL).title(" OUTPUT ")),
        panels[1],
    );

    if app.glance {
        let mut glance = vec![
            Line::styled(
                "WORKSPACE",
                Style::default().fg(ORANGE).add_modifier(Modifier::BOLD),
            ),
            Line::raw(""),
            Line::raw("Session: default"),
            Line::raw(format!("Commands: {}", app.workspace.commands)),
            Line::raw(format!("Errors: {}", app.workspace.errors)),
            Line::raw(format!("Variables: {}", app.workspace.variables.len())),
            Line::raw(format!("Memory: {} bytes", app.workspace.total_bytes())),
            Line::raw(format!("History: {} blocks", app.history.len())),
            Line::raw(format!("Saved: {}", if app.dirty { "No" } else { "Yes" })),
            Line::raw(""),
            Line::styled("VARIABLES", Style::default().fg(ORANGE)),
        ];

        for (index, (name, data)) in app.workspace.variables.iter().take(128).enumerate() {
            let marker = if index == app.selected_variable {
                ">"
            } else {
                " "
            };

            glance.push(Line::styled(
                format!("{marker} {name}: {} B", data.len()),
                Style::default().fg(BLUE),
            ));
        }

        glance.push(Line::raw(""));
        glance.push(Line::styled(
            "LIVE HEX PREVIEW",
            Style::default().fg(ORANGE),
        ));

        if let Some(name) = app.selected_name()
            && let Some(data) = app.workspace.variables.get(name)
        {
            for chunk in data.chunks(8).take(16) {
                let bytes = chunk
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");

                glance.push(Line::styled(bytes, Style::default().fg(BLUE)));
            }
        }

        frame.render_widget(
            Paragraph::new(glance)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(" GLANCE ")),
            main[1],
        );
    }

    let footer = format!(
        " {} | F1 Help F2 History F3 Glance F4 Hex F5 Run F7 Save F10 Exit",
        app.status,
    );

    frame.render_widget(
        Paragraph::new(footer)
            .style(Style::default().fg(GREEN))
            .block(Block::default().borders(Borders::ALL)),
        rows[2],
    );
}
