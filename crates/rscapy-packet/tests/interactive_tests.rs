use rscapy_packet::standard::{
    construction,
    interactive::{Workbench, complete},
};

fn packet() -> Vec<u8> {
    construction::ipv4_udp(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        49152,
        9000,
        &[1, 2, 3, 4],
    )
    .unwrap()
}

fn loaded() -> Workbench {
    let mut app = Workbench::default();

    app.load("ipv4", packet()).unwrap();

    app
}

#[test]
fn empty_workbench() {
    let app = Workbench::default();

    assert!(app.bytes().is_none());
    assert!(!app.is_modified());
}

#[test]
fn load_packet() {
    let app = loaded();

    assert_eq!(app.bytes().unwrap(), packet(),);

    assert_eq!(app.protocol(), "ipv4");
}

#[test]
fn reject_unknown_protocol() {
    let mut app = Workbench::default();

    assert!(app.load("unknown", packet()).is_err());
}

#[test]
fn reject_empty_packet() {
    let mut app = Workbench::default();

    assert!(app.load("ipv4", Vec::new()).is_err());
}

#[test]
fn failed_load_preserves_document() {
    let mut app = loaded();

    assert!(app.load("unknown", vec![1]).is_err());

    assert_eq!(app.bytes().unwrap(), packet(),);
}

#[test]
fn command_load() {
    let mut app = Workbench::default();

    let command = format!("load ipv4 {}", construction::hex(&packet()));

    app.execute(&command).unwrap();

    assert_eq!(app.bytes().unwrap(), packet(),);
}

#[test]
fn inspect_packet() {
    let app = loaded();

    let report = app.inspect().unwrap();

    assert!(!report.is_empty());
}

#[test]
fn edit_ttl() {
    let mut app = loaded();

    app.execute("set 0 ttl 32").unwrap();

    assert_eq!(app.bytes().unwrap()[8], 32,);

    assert!(app.is_modified());
}

#[test]
fn edit_hexadecimal_ttl() {
    let mut app = loaded();

    app.execute("set 0 ttl 0x20").unwrap();

    assert_eq!(app.bytes().unwrap()[8], 32,);
}

#[test]
fn failed_edit_is_atomic() {
    let mut app = loaded();

    assert!(app.execute("set 0 ttl 999").is_err());

    assert_eq!(app.bytes().unwrap(), packet(),);
}

#[test]
fn command_undo() {
    let mut app = loaded();

    app.execute("set 0 ttl 32").unwrap();

    app.execute("undo").unwrap();

    assert_eq!(app.bytes().unwrap(), packet(),);
}

#[test]
fn command_redo() {
    let mut app = loaded();

    app.execute("set 0 ttl 32").unwrap();
    app.execute("undo").unwrap();
    app.execute("redo").unwrap();

    assert_eq!(app.bytes().unwrap()[8], 32,);
}

#[test]
fn command_reset() {
    let mut app = loaded();

    app.execute("set 0 ttl 32").unwrap();
    app.execute("reset").unwrap();

    assert!(!app.is_modified());
}

#[test]
fn raw_edit() {
    let mut app = loaded();

    app.execute("edit 28 2 aabb").unwrap();

    assert_eq!(&app.bytes().unwrap()[28..30], &[0xaa, 0xbb],);
}

#[test]
fn raw_insert() {
    let mut app = loaded();

    app.execute("insert 32 aabb").unwrap();

    assert_eq!(app.bytes().unwrap().len(), 34,);
}

#[test]
fn raw_remove() {
    let mut app = loaded();

    app.execute("remove 28 2").unwrap();

    assert_eq!(app.bytes().unwrap().len(), 30,);
}

#[test]
fn normalize_after_edit() {
    let mut app = loaded();

    app.execute("edit 10 2 0000").unwrap();
    app.execute("normalize").unwrap();

    assert_eq!(app.bytes().unwrap(), packet(),);
}

#[test]
fn resolve_after_payload_growth() {
    let mut app = loaded();

    app.execute("insert 32 aabb").unwrap();
    app.execute("resolve").unwrap();

    assert_eq!(&app.bytes().unwrap()[2..4], &[0, 34],);

    assert_eq!(&app.bytes().unwrap()[24..26], &[0, 14],);
}

#[test]
fn history_records_failed_commands() {
    let mut app = loaded();

    assert!(app.execute("invalid-command").is_err());

    assert_eq!(app.history().back().unwrap(), "invalid-command",);
}

#[test]
fn history_is_bounded() {
    let mut app = Workbench::default();

    for _ in 0..150 {
        app.execute("help").unwrap();
    }

    assert_eq!(app.history().len(), 128);
}

#[test]
fn empty_command_not_saved() {
    let mut app = Workbench::default();

    app.execute("   ").unwrap();

    assert!(app.history().is_empty());
}

#[test]
fn command_completion() {
    assert_eq!(complete("norm"), vec!["normalize"],);
}

#[test]
fn ambiguous_completion() {
    assert!(complete("re").len() > 1);
}

#[test]
fn unknown_completion() {
    assert!(complete("zzzz").is_empty());
}

#[test]
fn compare_modified_packet() {
    let mut app = loaded();

    app.execute("edit 28 1 aa").unwrap();

    let output = app.execute("compare").unwrap();

    assert!(output.contains("Changed positions: 1"));
}

#[test]
fn export_packet() {
    let app = loaded();

    assert_eq!(app.export_hex().unwrap(), construction::hex(&packet()),);
}

#[test]
fn reject_command_without_packet() {
    let mut app = Workbench::default();

    assert!(app.execute("undo").is_err());
}

#[test]
fn command_size_limit() {
    let mut app = Workbench::default();

    let large = "x".repeat(140001);

    assert!(app.execute(&large).is_err());
    assert!(app.history().is_empty());
}

#[test]
fn available_protocols() {
    let mut app = Workbench::default();

    let output = app.execute("protocols").unwrap();

    assert!(output.contains("ipv4"));
    assert!(output.contains("dns"));
}

#[test]
fn field_inspection() {
    let mut app = loaded();

    let output = app.execute("field 0 ttl").unwrap();

    assert!(!output.is_empty());
}
