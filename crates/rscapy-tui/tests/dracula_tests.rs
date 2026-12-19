use ratatui::style::Color;

use rscapy_tui::dracula;

#[test]
fn dracula_background() {
    assert_eq!(dracula::BACKGROUND, Color::Rgb(40, 42, 54));
}

#[test]
fn dracula_foreground() {
    assert_eq!(dracula::FOREGROUND, Color::Rgb(248, 248, 242));
}

#[test]
fn dracula_armed_status() {
    assert_eq!(dracula::status_color(true, false), dracula::ORANGE);
}

#[test]
fn dracula_error_status() {
    assert_eq!(dracula::status_color(false, true), dracula::RED);
}

#[test]
fn dracula_ready_status() {
    assert_eq!(dracula::status_color(false, false), dracula::GREEN);
}
