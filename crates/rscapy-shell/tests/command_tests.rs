use rscapy_shell::{commands, workspace::Workspace};

#[test]
fn raw_command() {
    let mut workspace = Workspace::default();

    commands::execute(&mut workspace, "raw packet 01 02 03").unwrap();

    assert_eq!(workspace.variables["packet"], vec![1, 2, 3]);
}

#[test]
fn patch_command() {
    let mut workspace = Workspace::default();

    commands::execute(&mut workspace, "raw packet 01 02 03").unwrap();

    commands::execute(&mut workspace, "patch packet 1 ff").unwrap();

    assert_eq!(workspace.variables["packet"], vec![1, 255, 3]);
}

#[test]
fn copy_command() {
    let mut workspace = Workspace::default();

    commands::execute(&mut workspace, "raw original 01 02").unwrap();

    commands::execute(&mut workspace, "copy original modified").unwrap();

    commands::execute(&mut workspace, "patch modified 0 ff").unwrap();

    assert_eq!(workspace.variables["original"], vec![1, 2]);

    assert_eq!(workspace.variables["modified"], vec![255, 2]);
}

#[test]
fn invalid_command_preserves_packet() {
    let mut workspace = Workspace::default();

    commands::execute(&mut workspace, "raw packet 01 02").unwrap();

    assert!(commands::execute(&mut workspace, "patch packet 100 ff",).is_err());

    assert_eq!(workspace.variables["packet"], vec![1, 2]);
}

#[test]
fn command_checksum() {
    let mut workspace = Workspace::default();

    commands::execute(&mut workspace, "raw packet 45 00 00 3c 12 34").unwrap();

    assert_eq!(
        commands::execute(&mut workspace, "checksum packet",).unwrap(),
        "0xa88f"
    );
}

#[test]
fn command_recognition() {
    assert!(commands::is_command("raw packet ff"));
    assert!(commands::is_command("hex packet"));
    assert!(!commands::is_command("let x = 42;"));
}
