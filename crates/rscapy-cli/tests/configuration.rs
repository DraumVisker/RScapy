use std::process::Command;

#[test]
fn startup_profiles_and_permissions_are_process_scoped() {
    let home = std::env::temp_dir().join(format!("rscapy-config-{}", std::process::id()));
    std::fs::create_dir(&home).unwrap();
    let run = |args: &[&str], ok: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_rscapy"))
            .env("XDG_CONFIG_HOME", &home)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            ok,
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    assert_eq!(run(&["conf", "version"], true), env!("CARGO_PKG_VERSION"));
    run(&["conf", "set", "snaplen", "240"], true);
    assert_eq!(run(&["script-eval", "conf.snaplen"], true), "240");
    run(
        &[
            "script-eval",
            "conf.autosave=true; conf.snaplen=321; conf.monitor=true",
        ],
        true,
    );
    assert_eq!(run(&["conf", "snaplen"], true), "321");
    assert_eq!(run(&["conf", "monitor"], true), "false");
    run(&["conf", "switch", "lab"], true);
    assert_eq!(run(&["conf", "snaplen"], true), "65535");
    run(&["conf", "switch", "default"], true);
    run(&["conf", "set", "snaplen", "0"], false);
    run(&["conf", "set", "monitor", "true"], false);
    assert_eq!(
        run(&["script-eval", "--scapy-views", "conf.snaplen"], true),
        "321"
    );
    run(
        &["monitor-capture", "--denied", "test0", "1", "denied.pcap"],
        false,
    );
    run(
        &["monitor-capture", "--authorized", "any", "0", "denied.pcap"],
        false,
    );
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn startup_without_home_cannot_claim_a_persistent_write() {
    for args in [
        vec!["conf", "set", "snaplen", "432"],
        vec!["script-eval", "conf.save()"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rscapy"))
            .env_remove("HOME")
            .env_remove("XDG_CONFIG_HOME")
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Cannot save"));
    }
}
