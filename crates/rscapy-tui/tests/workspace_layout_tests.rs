use ratatui::layout::Rect;

use rscapy_tui::scroll_engine::ScrollState;

#[test]
fn vertical_seek_reaches_end() {
    let mut state = ScrollState::default();

    state.update_limits(100, 80, Rect::new(0, 0, 20, 10));

    state.seek_vertical(10, 10);

    assert_eq!(state.row, 90);
}

#[test]
fn horizontal_seek_reaches_end() {
    let mut state = ScrollState::default();

    state.update_limits(100, 80, Rect::new(0, 0, 20, 10));

    state.seek_horizontal(10, 10);

    assert_eq!(state.column, 60);
}

#[test]
fn scrollbar_seek_is_bounded() {
    let mut state = ScrollState::default();

    state.update_limits(100, 80, Rect::new(0, 0, 20, 10));

    state.seek_vertical(65535, 1);

    state.seek_horizontal(65535, 1);

    assert_eq!(state.row, 90);

    assert_eq!(state.column, 60);
}

#[test]
fn zero_extent_does_not_panic() {
    let mut state = ScrollState::default();

    state.seek_vertical(0, 0);

    state.seek_horizontal(0, 0);

    assert_eq!(state.row, 0);

    assert_eq!(state.column, 0);
}
