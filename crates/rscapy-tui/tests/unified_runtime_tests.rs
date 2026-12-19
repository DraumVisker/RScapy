use rscapy_tui::unified_runtime::UnifiedApp;

#[test]
fn editor_initially_empty() {
    let app = UnifiedApp::new();

    assert!(app.source().is_empty());
}

#[test]
fn editor_multiline_preserved() {
    let mut app = UnifiedApp::new();

    let source = ["let x = 10;", "    print(x);", ""].join(&char::from(10).to_string());

    app.replace_source(&source);

    assert_eq!(app.source(), source);
}

#[test]
fn editor_executes_script() {
    let mut app = UnifiedApp::new();

    app.replace_source("print(42);");
    app.execute();

    assert_eq!(app.output().trim(), "42");
}

#[test]
fn editor_persistent_runtime() {
    let mut app = UnifiedApp::new();

    app.replace_source("let x = 42;");
    app.execute();

    app.replace_source("x");
    app.execute();

    assert_eq!(app.output().trim(), "42");
}

#[test]
fn editor_history_recall() {
    let mut app = UnifiedApp::new();

    app.replace_source("print(42);");
    app.execute();

    app.replace_source("draft");
    app.previous_history();

    assert_eq!(app.source(), "print(42);");
}

#[test]
fn editor_history_restores_draft() {
    let mut app = UnifiedApp::new();

    app.replace_source("print(42);");
    app.execute();

    app.replace_source("unfinished draft");

    app.previous_history();
    app.next_history();

    assert_eq!(app.source(), "unfinished draft");
}

#[test]
fn editor_error_output() {
    let mut app = UnifiedApp::new();

    app.replace_source("unknown_api();");
    app.execute();

    assert!(app.output().contains("ERROR"));
}

#[test]
fn editor_selects_response_for_inspection() {
    let mut app = UnifiedApp::new();

    app.replace_source(
        r#"
        let pkt = (
            IP("192.0.2.1","192.0.2.2")
            / UDP(1,2)
            / Raw("one")
        ).build();

        let reply = (
            IP("192.0.2.2","192.0.2.1")
            / UDP(2,1)
            / Raw("reply")
        ).build();

        let inspect_target = "reply";
    "#,
    );

    app.execute();

    assert_eq!(app.inspection_target(), "reply");

    assert!(app.inspector().contains("33 bytes"));

    let reply_hex = app.hex();

    app.replace_source(r#"inspect_target = "pkt";"#);

    app.execute();

    assert_eq!(app.inspection_target(), "pkt");

    assert!(app.inspector().contains("31 bytes"));

    assert_ne!(app.hex(), reply_hex);
}

#[test]
fn invalid_inspection_target_falls_back() {
    let mut app = UnifiedApp::new();

    app.replace_source(r#"let inspect_target = "../invalid";"#);

    app.execute();

    assert_eq!(app.inspection_target(), "pkt");
}
