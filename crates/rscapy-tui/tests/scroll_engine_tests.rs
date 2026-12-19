use ratatui::layout::Rect;

use rscapy_tui::scroll_engine::{ScrollState, contains};

#[test]
fn vertical_scroll_is_bounded() {
    let mut state = ScrollState::default();

    state.update_limits(100, 20, Rect::new(0, 0, 20, 10));

    state.shift(1000, 0);

    assert_eq!(state.row, 90);
}

#[test]
fn negative_scroll_is_bounded() {
    let mut state = ScrollState::default();

    state.update_limits(100, 100, Rect::new(0, 0, 20, 10));

    state.shift(-10, -10);

    assert_eq!(state.row, 0);
    assert_eq!(state.column, 0);
}

#[test]
fn horizontal_scroll_is_bounded() {
    let mut state = ScrollState::default();

    state.update_limits(100, 100, Rect::new(0, 0, 20, 10));

    state.shift(0, 1000);

    assert_eq!(state.column, 80);
    assert_eq!(state.row, 0);
}

#[test]
fn independent_panel_states() {
    let mut first = ScrollState::default();
    let mut second = ScrollState::default();

    let area = Rect::new(0, 0, 20, 10);

    first.update_limits(100, 100, area);
    second.update_limits(100, 100, area);

    first.shift(10, 5);

    assert_eq!(second.row, 0);
    assert_eq!(second.column, 0);
}

#[test]
fn resize_clamps_scroll_position() {
    let mut state = ScrollState::default();

    state.update_limits(100, 100, Rect::new(0, 0, 20, 10));

    state.shift(100, 100);

    state.update_limits(100, 100, Rect::new(0, 0, 80, 80));

    assert_eq!(state.row, 20);
    assert_eq!(state.column, 20);
}

#[test]
fn short_content_cannot_overscroll() {
    let mut state = ScrollState::default();

    state.update_limits(5, 5, Rect::new(0, 0, 20, 10));

    state.shift(10, 10);

    assert_eq!(state.row, 0);
    assert_eq!(state.column, 0);
}

#[test]
fn start_and_end_navigation() {
    let mut state = ScrollState::default();

    state.update_limits(100, 100, Rect::new(0, 0, 20, 10));

    state.end();

    assert_eq!(state.row, 90);

    state.start();

    assert_eq!(state.row, 0);
}

#[test]
fn panel_hit_testing() {
    let area = Rect::new(10, 10, 20, 20);

    assert!(contains(area, 10, 10));
    assert!(contains(area, 29, 29));

    assert!(!contains(area, 30, 30));
    assert!(!contains(area, 9, 10));
}
