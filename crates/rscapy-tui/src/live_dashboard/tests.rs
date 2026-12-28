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
fn edit_evicted_record_while_recording_across_segments() {
    use rscapy_pcap::{
        archive::ArchiveReader,
        continuous::{CaptureEvent, CaptureSource},
        reader::CaptureRecord,
    };
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    struct Source(Arc<AtomicUsize>);
    impl CaptureSource for Source {
        fn link_type(&self) -> i32 {
            101
        }
        fn poll(&mut self) -> Result<CaptureEvent, String> {
            if self
                .0
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_err()
            {
                return Ok(CaptureEvent::Idle);
            }
            let data = vec![
                0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2,
                0, 8, 0, 0,
            ];
            Ok(CaptureEvent::Record(CaptureRecord {
                seconds: 1,
                microseconds: 0,
                link_type: 101,
                original_length: 28,
                captured_length: 28,
                data,
            }))
        }
    }
    fn wait(d: &mut Dashboard, ready: impl Fn(&Dashboard) -> bool) {
        let start = Instant::now();
        while !ready(d) {
            d.tick();
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{} {}",
                d.status(),
                d.message
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("sample.pcapng");
    let pending = Arc::new(AtomicUsize::new(513));
    let mut policy = CapturePolicy::default();
    policy.archive.rotate_packets = Some(512);
    let mut d = dashboard();
    d.capture = Some(
        ContinuousCapture::from_source(
            CaptureConfig {
                interface: "test".into(),
                filter: String::new(),
                output: output.clone(),
            },
            policy,
            Source(pending.clone()),
        )
        .unwrap(),
    );
    let mut rt = InteractiveRuntime::new();
    let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
    wait(&mut d, |d| {
        d.packets.rows.first().is_some_and(|r| r.sequence == 2)
    });
    d.input(key(KeyCode::Char('h')), &mut rt);
    pending.store(512, Ordering::Relaxed);
    wait(&mut d, |d| {
        d.history.as_ref().is_some_and(|h| h.current.is_some())
    });
    assert!(screen(&d, 100, 30).contains("Packet #1 "));
    let mut panel = crate::dissection_panel::DissectionPanel::open(&rt, &d);
    panel.handle_key(key(KeyCode::Char('w')), &mut rt);
    assert_eq!(rt.inspection_target(), "selected_packet");
    assert_eq!(rt.inspection_copy().unwrap().bytes()[8], 64);
    assert!(d.active());
    d.input(key(KeyCode::Enter), &mut rt);
    let result = rt
        .submit(r#"selected_packet.setfieldval(0, "ttl", 32); selected_packet.getfieldval("ttl")"#);
    assert!(
        result.success && result.output.trim_end().ends_with("32"),
        "{}",
        result.output
    );
    assert!(!rt.network_armed());
    d.input(key(KeyCode::End), &mut rt);
    wait(&mut d, |d| {
        d.history
            .as_ref()
            .and_then(|h| h.current.as_ref())
            .is_some_and(|r| r.sequence == 513)
    });
    d.input(key(KeyCode::Esc), &mut rt);
    assert!(d.history.is_none() && d.active());
    wait(&mut d, |d| {
        d.packets.rows.last().is_some_and(|r| r.sequence == 1025)
    });
    d.stop();
    d.capture.as_mut().unwrap().join().unwrap();
    let mut archive = ArchiveReader::open(&output, 3).unwrap();
    assert_eq!(archive.len(), 1025);
    assert_eq!(archive.read(0).unwrap().data[8], 64);
    assert!(ArchiveReader::snapshot(&output, 3, 1026, || false).is_err());
    assert!(ArchiveReader::snapshot(&output, 3, 1025, || true).is_err());
}

#[test]
fn navigation_clamps_to_available_rows() {
    assert_eq!(navigate(KeyCode::Up, 0, 0), 0);
    assert_eq!(navigate(KeyCode::PageDown, 0, 5), 5);
    assert_eq!(navigate(KeyCode::PageUp, 5, 5), 0);
    assert_eq!(navigate(KeyCode::Home, 3, 5), 0);
    assert_eq!(navigate(KeyCode::End, 3, 5), 5);
}

#[test]
fn raw_dissection_never_substitutes_a_stale_packet() {
    use crate::dissection_panel::DissectionPanel;
    use rscapy_pcap::{continuous::RecordEntry, reader::CaptureRecord};
    let mut d = dashboard();
    let mut rt = InteractiveRuntime::new();
    assert!(
        rt.submit(r#"let pkt=(IP("192.0.2.1","192.0.2.2")/UDP(1,2)).build();"#)
            .success
    );
    let before = rt.hex("pkt").unwrap();
    for (link_type, original_length) in [(101, 40), (101, 3), (65535, 3)] {
        d.packets.refresh(vec![RecordEntry {
            sequence: 1,
            record: std::sync::Arc::new(CaptureRecord {
                seconds: 1,
                microseconds: 0,
                original_length,
                captured_length: 3,
                link_type,
                data: vec![0xff, 0xee, 0xdd],
            }),
        }]);
        let mut panel = DissectionPanel::open(&rt, &d);
        let mut term = Terminal::new(TestBackend::new(120, 24)).unwrap();
        term.draw(|frame| panel.render(frame)).unwrap();
        let text: String = term
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(text.contains("ff ee dd"));
        assert!(text.contains("No decoded fields"));
        panel.handle_key(KeyEvent::from(KeyCode::Char('w')), &mut rt);
        assert_eq!(rt.inspection_target(), "pkt");
        assert_eq!(rt.hex("pkt").unwrap(), before);
    }
}

#[test]
fn capture_defaults_respect_explicit_edits_and_never_fall_back_to_another_device() {
    let mut d = Dashboard {
        devices: vec!["eth0".into(), "mon0".into()],
        ..Default::default()
    };
    assert!(d.apply_defaults("missing", "tcp"));
    assert!(d.devices.get(d.device).is_none());
    assert!(d.apply_defaults("mon0", "udp"));
    assert_eq!(d.device, 1);
    assert_eq!(d.filter, "udp");
    d.device_edited = true;
    d.filter_edited = true;
    d.filter.clear();
    assert!(!d.apply_defaults("eth0", "tcp"));
    assert_eq!(d.device, 1);
    assert!(d.filter.is_empty());
}

#[test]
fn new_dashboard_capture_consumes_one_grant_without_opening_an_invalid_device() {
    let config = rscapy_script::config::Config::default();
    assert!(config.set("iface", "invalid-device-name-over-15").is_err());
    config.set("iface", "fixture0").unwrap();
    config.set("filter", "udp").unwrap();
    config.set("monitor", "true").unwrap();
    let mut runtime = InteractiveRuntime::with_config(config);
    let mut d = Dashboard {
        visible: true,
        settings: true,
        devices: vec!["other".into(), "fixture0".into()],
        output: "unused.pcapng".into(),
        ..Default::default()
    };
    assert!(d.start(&mut runtime).is_err());
    d.input(
        KeyEvent::new(KeyCode::F(12), KeyModifiers::NONE),
        &mut runtime,
    );
    assert!(runtime.network_armed());
    assert_eq!(d.device, 1);
    assert_eq!(d.filter, "udp");
    // Simulate an invalid manual selection after applying valid defaults.
    d.device_edited = true;
    d.devices[1] = "invalid-device-name-over-15".into();
    assert_eq!(d.start(&mut runtime).unwrap_err(), "Invalid interface");
    assert!(!runtime.network_armed());
    assert!(d.capture.is_none());
    assert!(d.start(&mut runtime).unwrap_err().contains("F12"));
}
