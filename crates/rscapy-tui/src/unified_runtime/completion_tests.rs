use super::*;
use tui_textarea::DataCursor;

fn at_cursor(left: &str, right: &str) -> UnifiedApp {
    let mut app = UnifiedApp::with_runtime(InteractiveRuntime::with_config(Default::default()));
    app.replace_source(right);
    app.editor.insert_str(left);
    app
}

fn accept(app: &mut UnifiedApp, candidate: &str, key: KeyCode) {
    let popup = app.completion_popup.as_ref().unwrap();
    let index = popup
        .items
        .iter()
        .position(|name| name == candidate)
        .unwrap();
    for _ in 0..index {
        assert!(app.handle_popup_key(KeyCode::Down.into()));
    }
    assert!(app.handle_popup_key(key.into()));
    assert!(app.completion_popup.is_none());
}

#[test]
fn matching_suffix_moves_to_the_end_without_adding_an_undo_step() {
    let mut app = at_cursor("conf.snaplen", "");
    app.editor_key(KeyCode::Left.into());
    app.editor_key(KeyCode::Left.into());
    app.completion();
    assert_eq!(app.source(), "conf.snaplen");
    assert_eq!(app.editor.cursor(), DataCursor(0, 12));
    assert_eq!(app.status, "Completed conf.snaplen");
    app.editor_key(KeyCode::Char(';').into());
    assert_eq!(app.source(), "conf.snaplen;");
    app.editor_key(KeyCode::F(11).into());
    app.editor_key(KeyCode::Char('u').into());
    app.editor_key(KeyCode::Char('u').into());
    assert_eq!(app.source(), "");
}

#[test]
fn direct_completion_preserves_unicode_delimiters_and_previous_edits() {
    let start = "print(\"سلام 🦀\"); sniff_stat";
    let rest = "(); conf.snaplen + 1;\n// 世界";
    let mut app = at_cursor(&format!("// α\n{start}"), &format!("s{rest}"));
    app.completion();
    assert_eq!(app.source(), format!("// α\n{start}us{rest}"));
    assert_eq!(
        app.editor.cursor(),
        DataCursor(1, start.chars().count() + 2)
    );
    assert!(app.editor.undo());
    assert_eq!(app.source(), format!("// α\n{start}s{rest}"));
    assert!(app.editor.redo());
    assert_eq!(app.source(), format!("// α\n{start}us{rest}"));
}

#[test]
fn popup_replaces_only_the_current_identifier_on_enter_or_tab() {
    for key in [KeyCode::Enter, KeyCode::Tab] {
        let mut app = at_cursor("猫 + conf.s", "tale_42.next(x), conf.iface;\nother()");
        let original = app.source();
        app.editor.set_yank_text("keep");
        app.completion();
        accept(&mut app, "conf.snaplen", key);
        assert_eq!(
            app.source(),
            "猫 + conf.snaplen.next(x), conf.iface;\nother()"
        );
        assert_eq!(app.editor.cursor(), DataCursor(0, 16));
        assert_eq!(app.editor.yank_text(), "keep");
        assert_eq!(app.status, "Completed conf.snaplen");

        // TextArea records replacing a selection as a deletion and an insertion.
        assert!(app.editor.undo());
        assert!(app.editor.undo());
        assert_eq!(app.source(), original);
    }
}

#[test]
fn popup_cancellation_preserves_the_original_suffix_and_cursor() {
    let mut app = at_cursor("conf.s", "naplen + 1");
    app.completion();
    assert!(app.handle_popup_key(KeyCode::Esc.into()));
    assert_eq!(app.source(), "conf.snaplen + 1");
    assert_eq!(app.editor.cursor(), DataCursor(0, 6));
}

#[test]
fn completion_can_remove_a_tail_ending_beyond_the_last_jump_column() {
    let prefix = "conf.snaplen";
    let tail = "_".repeat(MAX_SOURCE - prefix.len());
    let mut app = at_cursor(prefix, &tail);
    app.completion();
    assert_eq!(app.source(), prefix);
    assert_eq!(app.editor.cursor(), DataCursor(0, prefix.len()));
    assert!(app.editor.undo());
    assert!(app.source() == format!("{prefix}{tail}"));
}

#[test]
fn completion_checks_the_resulting_source_in_bytes_before_editing() {
    let end = ";\nπ";
    for (prefix, tail) in [("conf.snapl", "e"), ("conf.s", "naple")] {
        for extra in [0, 1] {
            let padding = " ".repeat(MAX_SOURCE - "conf.snaplen".len() - end.len() + extra);
            let mut app = at_cursor(prefix, &format!("{tail}{end}{padding}"));
            let cursor = app.editor.cursor();
            let original = app.source();
            assert_eq!(original.len(), MAX_SOURCE - 1 + extra);
            app.completion();
            if prefix == "conf.s" {
                accept(&mut app, "conf.snaplen", KeyCode::Enter);
            }
            assert_eq!(app.source().len(), MAX_SOURCE);
            if extra == 0 {
                assert!(app.source().starts_with("conf.snaplen;\nπ"));
                assert_eq!(app.editor.cursor(), DataCursor(0, 12));
                assert!(app.editor.undo());
            } else {
                assert_eq!(app.editor.cursor(), cursor);
                assert_eq!(app.status, "Editor size limit reached");
            }
            assert!(app.source() == original);
        }
    }
}
