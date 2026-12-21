use super::*;
use ratatui::{Terminal, backend::TestBackend};
use rscapy_pcap::metrics::Rate;

fn dashboard() -> Dashboard {
    let mut seconds = vec![
        Rate {
            packets: 1,
            bytes: 64
        };
        11
    ];
    seconds[0] = Rate {
        packets: 100,
        bytes: 6400,
    };
    Dashboard {
        visible: true,
        metrics: Some(LiveMetrics {
            packets: 110,
            bytes: 7040,
            min_len: 64,
            max_len: 64,
            histogram: [110, 0, 0, 0, 0, 0, 0, 0],
            seconds,
        }),
        ..Dashboard::default()
    }
}

fn screen(dashboard: &Dashboard, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|frame| dashboard.render(frame, false))
        .unwrap();
    terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect()
}

#[test]
fn window_selects_newest_seconds_and_freeze_is_independent_of_row_pause() {
    let mut d = dashboard();
    let mut runtime = InteractiveRuntime::new();
    let initial = screen(&d, 80, 24);
    assert!(initial.contains("pkt/s 1 peak 1 "));
    assert!(initial.contains("B/s   64 peak 64 "));
    for key in ['+', 'f', ' '] {
        assert!(d.input(KeyEvent::from(KeyCode::Char(key)), &mut runtime));
    }
    let wide = screen(&d, 80, 24);
    assert!(wide.contains("FROZEN 30s"));
    assert!(wide.contains("pkt/s 1 peak 100"));
    assert!(wide.contains("B/s   64 peak 6400"));
    assert!(wide.contains("PAUSED"));
    d.input(KeyEvent::from(KeyCode::Char(' ')), &mut runtime);
    assert!(!d.packets.paused && d.frozen);
    assert!(!d.input(KeyEvent::from(KeyCode::F(10)), &mut runtime));
    screen(&d, 4, 3);
}

#[test]
fn filter_editor_cancels_invalid_changes_and_does_not_touch_bpf() {
    let mut d = dashboard();
    let mut runtime = InteractiveRuntime::new();
    d.filter = "tcp".into();
    for c in "/len>=64".chars() {
        d.input(KeyEvent::from(KeyCode::Char(c)), &mut runtime);
    }
    d.input(KeyEvent::from(KeyCode::Enter), &mut runtime);
    assert_eq!(d.packets.expression, "len>=64");
    for key in [
        KeyCode::Char('/'),
        KeyCode::Char('x'),
        KeyCode::Enter,
        KeyCode::Esc,
    ] {
        d.input(KeyEvent::from(key), &mut runtime);
    }
    assert!(d.visible && d.editing.is_none());
    assert_eq!(d.packets.expression, "len>=64");
    assert_eq!(d.filter, "tcp");
}

#[test]
fn exports_full_snapshot_not_chart_window_or_filtered_rows() {
    let mut d = dashboard();
    d.frozen = true;
    d.packets.filter("seq>1000").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let metrics = d.metrics.as_ref().unwrap();
    for (csv, expected) in [(true, metrics.csv()), (false, metrics.json())] {
        let file = d.export(dir.path(), csv).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), expected);
        assert!(d.export(&file, csv).is_err());
    }
    assert!(Dashboard::default().export(dir.path(), false).is_err());
}

#[test]
fn limits_are_optional_positive_and_checked() {
    let mut d = Dashboard::default();
    assert_eq!(d.policy().unwrap().archive.max_bytes, None);
    d.limits = ["10000", "1000", "25", "3"].map(str::to_owned);
    let archive = d.policy().unwrap().archive;
    assert_eq!(archive.max_bytes, Some(10000));
    assert_eq!(archive.rotate_bytes, Some(1000));
    assert_eq!(archive.rotate_packets, Some(25));
    assert_eq!(archive.max_files, Some(3));
    for invalid in ["0", "-1", "4294967296", "abc"] {
        d.limits[3] = invalid.into();
        assert!(d.policy().is_err());
    }
}

#[test]
fn navigation_clamps_to_available_rows() {
    assert_eq!(navigate(KeyCode::Up, 0, 0), 0);
    assert_eq!(navigate(KeyCode::PageDown, 0, 5), 5);
    assert_eq!(navigate(KeyCode::PageUp, 5, 5), 0);
    assert_eq!(navigate(KeyCode::Home, 3, 5), 0);
    assert_eq!(navigate(KeyCode::End, 3, 5), 5);
}
