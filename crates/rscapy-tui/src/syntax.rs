use ratatui::{buffer::Buffer, layout::Rect, style::Color};

use crate::dracula;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Plain,
    Keyword,
    String,
    Number,
    Comment,
    Protocol,
    Function,
    Operator,
}

impl TokenKind {
    pub fn color(self) -> Color {
        match self {
            Self::Plain => dracula::FOREGROUND,
            Self::Keyword => dracula::PINK,
            Self::String => dracula::YELLOW,
            Self::Number => dracula::PURPLE,
            Self::Comment => dracula::COMMENT,
            Self::Protocol => dracula::CYAN,
            Self::Function => dracula::GREEN,
            Self::Operator => dracula::PINK,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

fn identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == 95
}

fn identifier_part(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == 95
}

fn classify(word: &str, function_call: bool) -> TokenKind {
    match word {
        "let" | "const" | "if" | "else" | "for" | "while" | "loop" | "in" | "fn" | "return"
        | "break" | "continue" | "switch" | "throw" | "try" | "catch" | "do" | "until"
        | "import" | "export" => TokenKind::Keyword,

        "true" | "false" => TokenKind::Number,

        "IP" | "IPv6" | "Ether" | "TCP" | "UDP" | "ARP" | "ICMP" | "DNS" | "Raw" | "PacketList" => {
            TokenKind::Protocol
        }

        _ if function_call => TokenKind::Function,

        _ => TokenKind::Plain,
    }
}

pub fn tokenize(line: &str) -> Vec<Token> {
    let bytes = line.as_bytes();

    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let start = i;
        let byte = bytes[i];

        let kind = if bytes[i..].starts_with(b"//") {
            i = bytes.len();

            TokenKind::Comment
        } else if byte == 34 || byte == 39 {
            i += 1;

            while i < bytes.len() {
                if bytes[i] == 92 {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == byte {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }

            TokenKind::String
        } else if byte.is_ascii_digit() {
            i += 1;

            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit() || matches!(bytes[i], 46 | 95 | 120 | 88))
            {
                i += 1;
            }

            TokenKind::Number
        } else if identifier_start(byte) {
            i += 1;

            while i < bytes.len() && identifier_part(bytes[i]) {
                i += 1;
            }

            let next = bytes[i..].iter().find(|value| !value.is_ascii_whitespace());

            classify(&line[start..i], next == Some(&40))
        } else if matches!(
            byte,
            43 | 45 | 42 | 47 | 61 | 33 | 60 | 62 | 38 | 124 | 37 | 94
        ) {
            i += 1;

            TokenKind::Operator
        } else {
            let width = line[i..].chars().next().map_or(1, char::len_utf8);

            i += width;

            TokenKind::Plain
        };

        tokens.push(Token {
            start,
            end: i,
            kind,
        });
    }

    tokens
}

pub fn styled_line(line: &str) -> ratatui::text::Line<'static> {
    use ratatui::style::Style;
    use ratatui::text::{Line, Span};

    Line::from(
        tokenize(line)
            .into_iter()
            .map(|token| {
                Span::styled(
                    line[token.start..token.end].to_string(),
                    Style::default().fg(token.kind.color()),
                )
            })
            .collect::<Vec<_>>(),
    )
}

fn ascii_printable(line: &str) -> bool {
    line.bytes().all(|byte| matches!(byte, 32..=126))
}

pub fn highlight_editor(buffer: &mut Buffer, area: Rect, lines: &[String]) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let gutter = lines.len().max(1).to_string().len() + 2;

    let Ok(gutter) = u16::try_from(gutter) else {
        return;
    };

    if gutter >= area.width {
        return;
    }

    let start_x = area.x.saturating_add(gutter);
    let end_x = area.right();

    for y in area.y..area.bottom() {
        let mut number = String::new();

        for x in area.x..start_x {
            let Some(cell) = buffer.cell((x, y)) else {
                continue;
            };

            number.push_str(cell.symbol());
        }

        let Ok(line_number) = number.trim().parse::<usize>() else {
            continue;
        };

        let Some(index) = line_number.checked_sub(1) else {
            continue;
        };

        let Some(line) = lines.get(index) else {
            continue;
        };

        if !ascii_printable(line) {
            continue;
        }

        let visible = line.len().min(usize::from(end_x - start_x));

        if visible == 0 {
            continue;
        }

        // Match actual rendered cells before styling.
        // Never assume a horizontally scrolled row
        // corresponds to the start of its source.

        let matches = line.as_bytes()[..visible]
            .iter()
            .enumerate()
            .all(|(offset, byte)| {
                let x = start_x + offset as u16;

                buffer
                    .cell((x, y))
                    .is_some_and(|cell| cell.symbol().as_bytes() == [*byte])
            });

        if !matches {
            continue;
        }

        for token in tokenize(line) {
            if token.kind == TokenKind::Plain {
                continue;
            }

            let end = token.end.min(visible);

            for offset in token.start..end {
                let x = start_x + offset as u16;

                if let Some(cell) = buffer.cell_mut((x, y)) {
                    // Preserve the cursor and selection.
                    if cell.bg == dracula::BACKGROUND
                        || cell.bg == dracula::SURFACE
                        || cell.bg == dracula::CURRENT_LINE
                    {
                        cell.set_fg(token.kind.color());
                    }
                }
            }
        }
    }
}

pub fn console_color(line: &str) -> Color {
    if line.starts_with("ERROR") || line.contains("[Error]") {
        dracula::RED
    } else if line.contains("[Warning]") {
        dracula::ORANGE
    } else if line.contains("TRANSPORT_CHECKSUM_VALID") {
        dracula::GREEN
    } else if line.contains("Mode: PREVIEW") {
        dracula::CYAN
    } else if line.contains("Mode: MEMORY") {
        dracula::GREEN
    } else if line.contains("Mode: LIVE") {
        dracula::ORANGE
    } else {
        dracula::FOREGROUND
    }
}
