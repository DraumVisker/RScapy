use std::{fs, path::PathBuf, process::Command};

struct ConfigHome {
    root: PathBuf,
    primary: PathBuf,
    backup: PathBuf,
}

impl ConfigHome {
    fn new(case: &str) -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("rscapy-config-{}-{case}", std::process::id()));
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&root).unwrap();
        Self {
            primary: root.join("rscapy/config.toml"),
            backup: root.join("rscapy/config.toml.bak"),
            root,
        }
    }

    fn with_snaplen(case: &str, autosave: bool) -> Self {
        let home = Self::new(&format!("{case}-{autosave}"));
        home.run(&["conf", "set", "snaplen", "432"], true);
        if autosave {
            home.run(&["conf", "set", "autosave", "true"], true);
        }
        home
    }

    fn run(&self, args: &[&str], ok: bool) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_rscapy"))
            .env_remove("HOME")
            .env("XDG_CONFIG_HOME", &self.root)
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
    }

    fn assert_single_rotation(&self, args: &[&str]) {
        let previous = fs::read_to_string(&self.primary).unwrap();
        self.run(args, true);
        let current = fs::read_to_string(&self.primary).unwrap();
        assert_ne!(current, previous, "{args:?} did not persist the change");
        assert_eq!(
            fs::read_to_string(&self.backup).unwrap(),
            previous,
            "{args:?}"
        );

        self.run(args, true);
        assert_eq!(fs::read_to_string(&self.primary).unwrap(), current);
        assert_eq!(
            fs::read_to_string(&self.backup).unwrap(),
            previous,
            "repeating {args:?} rotated the backup"
        );
    }

    fn assert_repair(&self, args: &[&str]) {
        let recovered = fs::read_to_string(&self.backup).unwrap();
        self.run(args, true);
        assert_eq!(fs::read_to_string(&self.primary).unwrap(), recovered);
        assert_eq!(fs::read_to_string(&self.backup).unwrap(), recovered);
    }
}

impl Drop for ConfigHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn check_reset(autosave: bool) {
    let home = ConfigHome::with_snaplen("reset", autosave);
    home.assert_single_rotation(&["conf", "reset"]);
    assert_eq!(home.run(&["conf", "snaplen"], true), "65535");

    fs::write(&home.primary, "broken").unwrap();
    assert_eq!(home.run(&["conf", "snaplen"], true), "432");
    assert_eq!(fs::read_to_string(&home.primary).unwrap(), "broken");
    home.assert_repair(&["conf", "switch", "default"]);
}

fn check_switch(autosave: bool) {
    let home = ConfigHome::with_snaplen("switch", autosave);
    home.assert_single_rotation(&["conf", "switch", "lab"]);
    assert_eq!(home.run(&["conf", "snaplen"], true), "65535");
    home.assert_single_rotation(&["conf", "switch", "default"]);
    assert_eq!(home.run(&["conf", "snaplen"], true), "432");

    // The backup selects lab, whose settings are already at their defaults.
    fs::remove_file(&home.primary).unwrap();
    home.assert_repair(&["conf", "reset"]);
}

#[test]
fn reset_preserves_the_previous_primary_with_autosave() {
    check_reset(true);
}

#[test]
fn reset_preserves_the_previous_primary_without_autosave() {
    check_reset(false);
}

#[test]
fn switch_preserves_the_previous_primary_with_autosave() {
    check_switch(true);
}

#[test]
fn switch_preserves_the_previous_primary_without_autosave() {
    check_switch(false);
}

#[test]
fn startup_profiles_and_permissions_are_process_scoped() {
    let home = ConfigHome::new("startup");
    let run = |args: &[&str], ok: bool| home.run(args, ok);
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
