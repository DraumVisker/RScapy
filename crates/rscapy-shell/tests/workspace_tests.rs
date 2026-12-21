use rscapy_shell::persistence;
use rscapy_shell::workspace::Workspace;

#[test]
fn workspace_insert() {
    let mut workspace = Workspace::default();

    workspace.insert("packet".into(), vec![1, 2, 3]).unwrap();

    assert_eq!(workspace.total_bytes(), 3);
}

#[test]
fn workspace_replacement() {
    let mut workspace = Workspace::default();

    workspace.insert("packet".into(), vec![1, 2, 3]).unwrap();
    workspace.insert("packet".into(), vec![4]).unwrap();

    assert_eq!(workspace.total_bytes(), 1);
}

#[test]
fn invalid_variable_name() {
    let mut workspace = Workspace::default();

    assert!(workspace.insert("../invalid".into(), vec![1]).is_err());
}

#[test]
fn persistent_workspace() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session.json");

    let mut workspace = Workspace::default();

    workspace.insert("packet".into(), vec![1, 2, 3]).unwrap();

    persistence::save(&path, &workspace).unwrap();

    let restored = persistence::load(&path).unwrap();

    assert_eq!(restored.variables, workspace.variables);
}

#[test]
fn persisted_variables_follow_insert_rules() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session.json");
    let mut workspace = Workspace::default();
    workspace.variables.insert("bad/name".into(), vec![1]);
    assert!(persistence::save(&path, &workspace).is_err());
    assert!(!path.exists());

    std::fs::write(
        &path,
        r#"{"version":1,"workspace":{"variables":{"bad/name":[1]},"commands":0,"errors":0}}"#,
    )
    .unwrap();
    assert!(persistence::load(&path).is_err());
}

#[test]
fn malformed_session() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session.json");

    std::fs::write(&path, "invalid JSON").unwrap();

    assert!(persistence::load(&path).is_err());
}

#[test]
fn invalid_session_name() {
    assert!(persistence::session_path("../invalid").is_err());
}
