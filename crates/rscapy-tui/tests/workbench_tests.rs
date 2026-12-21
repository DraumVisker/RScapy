use rscapy_tui::{hexview, views};

#[test]
fn hex_view_contains_bytes() {
    let text = hexview::render(&[0x45, 0x00, 0xff]);

    assert!(text.contains("45 00 ff"));
}

#[test]
fn hex_view_empty() {
    assert!(hexview::render(&[]).is_empty());
}

#[test]
fn history_preserves_multiline_blocks() {
    let mut history = Vec::new();

    let code = "let x = 10;
let y = 20;
x + y";

    views::push_history(&mut history, code.into());

    assert_eq!(history[0], code);
}

#[test]
fn history_avoids_consecutive_duplicates() {
    let mut history = Vec::new();

    views::push_history(&mut history, "test".into());
    views::push_history(&mut history, "test".into());

    assert_eq!(history.len(), 1);
}

#[test]
fn history_respects_limit() {
    let mut history = Vec::new();

    for index in 0..300 {
        views::push_history(&mut history, format!("command {index}"));
    }

    assert_eq!(history.len(), views::MAX_HISTORY);
}

#[test]
fn history_rejects_oversized_block() {
    let mut history = Vec::new();

    views::push_history(&mut history, "x".repeat(views::MAX_BLOCK_SIZE + 1));

    assert!(history.is_empty());
}

#[test]
fn history_persistence_roundtrip() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.json");

    let history = vec![
        String::from(
            "let x = 10;
x + 1",
        ),
        String::from("checksum packet"),
    ];

    views::save_history(&path, &history).unwrap();

    let restored = views::load_history(&path).unwrap();

    assert_eq!(restored, history);
}

#[test]
fn invalid_history_does_not_replace_previous_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.json");
    views::save_history(&path, &["previous".into()]).unwrap();
    assert!(views::save_history(&path, &["x".repeat(views::MAX_BLOCK_SIZE + 1)]).is_err());
    assert!(views::save_history(&path, &vec![String::new(); views::MAX_HISTORY + 1]).is_err());
    assert_eq!(views::load_history(&path).unwrap(), ["previous"]);
}

#[test]
fn history_rejects_corrupted_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.json");

    std::fs::write(&path, "invalid JSON").unwrap();

    assert!(views::load_history(&path).is_err());
}
