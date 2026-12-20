use ratatui::{Terminal, backend::TestBackend, layout::Rect};

use rscapy_tui::{
    dracula,
    professional_ui::{self, Navigation},
};

#[test]
fn navigation_uses_real_hit_regions() {
    let regions = professional_ui::navigation_regions(Rect::new(0, 0, 100, 2), true);

    assert_eq!(regions.len(), 5);

    assert_eq!(
        professional_ui::navigation_at(&regions, 1, 0,),
        Some(Navigation::Editor)
    );
}

#[test]
fn hidden_capture_tab_is_not_clickable() {
    let regions = professional_ui::navigation_regions(Rect::new(0, 0, 100, 2), false);

    assert_eq!(regions.len(), 4);

    assert!(
        regions
            .iter()
            .all(|region| { region.navigation != Navigation::Capture })
    );
}

#[test]
fn narrow_navigation_stays_inside_viewport() {
    let area = Rect::new(0, 0, 20, 1);

    let regions = professional_ui::navigation_regions(area, true);

    assert!(
        regions
            .iter()
            .all(|region| { region.area.right() <= area.right() })
    );
}

#[test]
fn inactive_panel_uses_muted_border() {
    assert_eq!(
        rscapy_tui::scroll_engine::border_color(false, dracula::PURPLE,),
        dracula::BORDER,
    );
}

#[test]
fn active_panel_preserves_semantic_color() {
    assert_eq!(
        rscapy_tui::scroll_engine::border_color(true, dracula::CYAN,),
        dracula::CYAN,
    );
}

#[test]
fn header_renders_on_terminal_backend() {
    let backend = TestBackend::new(120, 4);

    let mut terminal = Terminal::new(backend).unwrap();

    terminal
        .draw(|frame| {
            professional_ui::render_header(frame, Rect::new(0, 0, 120, 1), false, "test", "pkt");
        })
        .unwrap();

    let buffer = terminal.backend().buffer();

    let text = (0..120)
        .filter_map(|x| buffer.cell((x, 0)))
        .map(|cell| cell.symbol())
        .collect::<String>();

    assert!(text.contains("RSCAPY"));

    assert!(text.contains("OFFLINE"));
}
