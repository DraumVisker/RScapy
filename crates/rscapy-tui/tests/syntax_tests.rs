use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::Color,
    widgets::{Block, Borders, Widget},
};

use rscapy_tui::{
    dracula,
    syntax::{TokenKind, console_color, highlight_editor, styled_line, tokenize},
};

use tui_textarea::TextArea;

fn kind(source: &str, word: &str) -> TokenKind {
    tokenize(source)
        .iter()
        .find(|token| &source[token.start..token.end] == word)
        .unwrap()
        .kind
}

#[test]
fn keyword_pink() {
    assert_eq!(kind("let pkt = 1;", "let"), TokenKind::Keyword);

    assert_eq!(TokenKind::Keyword.color(), dracula::PINK);
}

#[test]
fn protocol_cyan() {
    assert_eq!(kind("UDP(10,20)", "UDP"), TokenKind::Protocol);
}

#[test]
fn string_yellow() {
    assert_eq!(kind(r#"Raw("hello")"#, r#""hello""#), TokenKind::String);
}

#[test]
fn number_purple() {
    assert_eq!(kind("UDP(49152,9000)", "49152"), TokenKind::Number);
}

#[test]
fn function_green() {
    assert_eq!(kind("print(pkt.show())", "print"), TokenKind::Function);
}

#[test]
fn method_green() {
    assert_eq!(kind("pkt.build()", "build"), TokenKind::Function);
}

#[test]
fn comment_color() {
    assert_eq!(
        kind("let x = 1; // comment", "// comment"),
        TokenKind::Comment
    );
}

#[test]
fn comment_marker_inside_string() {
    assert_eq!(kind(r#"Raw("//text")"#, r#""//text""#), TokenKind::String);
}

#[test]
fn operator_color() {
    assert_eq!(kind("IP() / UDP()", "/"), TokenKind::Operator);
}

#[test]
fn ordinary_identifier() {
    assert_eq!(kind("let pkt = 1;", "pkt"), TokenKind::Plain);
}

#[test]
fn unicode_token_boundaries() {
    let source = "let x = سلام;";

    for token in tokenize(source) {
        assert!(source.is_char_boundary(token.start));
        assert!(source.is_char_boundary(token.end));
    }
}

#[test]
fn unterminated_string_is_supported() {
    let source = r#"Raw("unfinished"#;

    assert_eq!(tokenize(source).last().unwrap().kind, TokenKind::String);
}

#[test]
fn empty_line_is_supported() {
    assert!(tokenize("").is_empty());
}

#[test]
fn styled_history_preserves_source() {
    let source = "let pkt = UDP(1,2);";

    let rendered = styled_line(source);

    let restored = rendered
        .spans
        .iter()
        .map(|span| span.content.as_ref())
        .collect::<String>();

    assert_eq!(restored, source);
}

#[test]
fn console_error_is_red() {
    assert_eq!(console_color("ERROR: invalid packet"), dracula::RED);
}

#[test]
fn console_preview_is_cyan() {
    assert_eq!(console_color("Mode: PREVIEW"), dracula::CYAN);
}

#[test]
fn rendered_editor_has_colored_keywords() {
    let area = Rect::new(0, 0, 50, 5);

    let mut editor = TextArea::new(vec!["let pkt = UDP(1,2);".to_string()]);

    dracula::editor_style(&mut editor);

    editor.set_block(Block::default().borders(Borders::ALL));

    let mut buffer = Buffer::empty(area);

    (&editor).render(area, &mut buffer);

    let inner = editor.block().unwrap().inner(area);

    highlight_editor(&mut buffer, inner, editor.lines());

    assert!(
        buffer
            .content
            .iter()
            .any(|cell| { cell.symbol() == "e" && cell.fg == dracula::PINK })
    );

    assert!(
        buffer
            .content
            .iter()
            .any(|cell| { cell.symbol() == "U" && cell.fg == dracula::CYAN })
    );
}

#[test]
fn overlay_preserves_rendered_symbols() {
    let area = Rect::new(0, 0, 50, 5);

    let mut editor = TextArea::new(vec!["print(123);".to_string()]);

    dracula::editor_style(&mut editor);

    let mut buffer = Buffer::empty(area);

    (&editor).render(area, &mut buffer);

    let previous: Vec<_> = buffer
        .content
        .iter()
        .map(|cell| cell.symbol().to_string())
        .collect();

    highlight_editor(&mut buffer, area, editor.lines());

    let current: Vec<_> = buffer
        .content
        .iter()
        .map(|cell| cell.symbol().to_string())
        .collect();

    assert_eq!(previous, current);
}

#[test]
fn empty_viewport_does_not_panic() {
    let area = Rect::new(0, 0, 0, 0);

    let mut buffer = Buffer::empty(area);

    highlight_editor(&mut buffer, area, &[]);
}

#[test]
fn dracula_palette_matches_expected_values() {
    assert_eq!(TokenKind::Protocol.color(), Color::Rgb(139, 233, 253));

    assert_eq!(TokenKind::String.color(), Color::Rgb(241, 250, 140));
}
