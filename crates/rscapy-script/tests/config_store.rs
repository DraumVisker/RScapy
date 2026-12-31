use rscapy_script::config::{Config, Settings};
use std::fs;
use tempfile::tempdir;

#[test]
fn shared_session_and_notifications() {
    let c = Config::default();
    let clone = c.clone();
    let rx = c.subscribe();
    assert_eq!(c.snapshot(), Settings::default());
    assert_eq!(c.keys().len(), 9);
    clone.set("monitor", "true").unwrap();
    assert!(c.snapshot().monitor);
    assert!(!c.dirty());
    assert_eq!(rx.try_recv().unwrap(), c.revision());
    assert!(!c.export_toml().contains("monitor"));
    clone.set("history_limit", "256").unwrap();
    assert!(c.dirty());
    assert!(c.diff().contains("history_limit"));
    assert!(c.search("HISTORY").contains("source: session"));
    assert!(c.help("iface").contains("category: capture"));
    c.save().unwrap();
    assert!(!c.dirty());
    c.reset().unwrap();
    c.load().unwrap();
    assert_eq!(c.snapshot().history_limit, 256);
    assert!(!c.snapshot().monitor);
}
#[test]
fn invalid_updates_are_atomic() {
    let c = Config::default();
    for (key, value) in [
        ("iface", "ANY"),
        ("iface", "eth 0"),
        ("iface", "x\0"),
        ("filter", "x\0"),
        ("snaplen", "65536"),
        ("snaplen", "0"),
        ("timeout_ms", "2001"),
        ("timeout_ms", "0"),
        ("history_limit", "257"),
        ("history_limit", "0"),
        ("monitor", "True"),
        ("autosave", "1"),
        ("other", "false"),
    ] {
        assert!(c.set(key, value).is_err());
    }
    for text in [
        "schema_version=3",
        "monitor=true",
        "verbose=-1",
        "verbose=4",
        "verbose='2'",
        "theme=1",
        "theme='light'",
        "snaplen='5'",
        "iface='any'",
        "filter=\"\\u0000\"",
        "autosave=true\nunknown=1",
        "snaplen=1\nsnaplen=2",
        "",
        &" ".repeat(65537),
        &format!("x={}", "[".repeat(30000)),
    ] {
        assert!(c.import_toml(text).is_err(), "accepted: {text:?}");
    }
    assert_eq!(c.revision(), 0);
    assert!(!c.dirty());
}
#[test]
fn display_settings_persist_per_profile_and_default_on_older_files() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("config");
    let c = Config::at(dir.clone());
    c.import_toml("schema_version=2\nactive='default'\n[profiles.default]\nsnaplen=50")
        .unwrap();
    assert_eq!(c.snapshot().verbose, 1);
    assert_eq!(c.snapshot().theme, "dracula");
    c.set("verbose", "0").unwrap();
    c.set("theme", "monochrome").unwrap();
    c.switch("lab").unwrap();
    assert_eq!(c.snapshot(), Settings::default());
    c.set("verbose", "3").unwrap();
    c.save().unwrap();
    let reader = Config::at(dir);
    reader.load().unwrap();
    assert_eq!(reader.snapshot().verbose, 3);
    assert_eq!(reader.snapshot().theme, "dracula");
    reader.switch("default").unwrap();
    assert_eq!(reader.snapshot().verbose, 0);
    assert_eq!(reader.snapshot().theme, "monochrome");
}

#[test]
fn profiles_and_migration() {
    let c = Config::default();
    c.import_toml("schema_version=1\niface='eth0'\ntimeout_ms=1")
        .unwrap();
    c.set("monitor", "true").unwrap();
    assert!(c.switch("../escape").is_err());
    c.switch("lab-1").unwrap();
    assert_eq!(c.snapshot(), Settings::default());
    let filter = "tcp and (port 443 or port 80) # ' \\ \"";
    c.set("filter", filter).unwrap();
    let other = Config::default();
    other.import_toml(&c.export_toml()).unwrap();
    assert_eq!(other.profile(), "lab-1");
    assert_eq!(other.snapshot().filter, filter);
    other.switch("default").unwrap();
    assert_eq!(other.snapshot().iface, "eth0");
    assert!(!other.snapshot().monitor);
    for n in 0..30 {
        other.switch(&n.to_string()).unwrap();
    }
    assert!(other.switch("overflow").is_err());
    assert_eq!(other.profiles().len(), 32);
}
#[test]
fn disk_recovery_and_stale_writers() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rscapy");
    let path = dir.join("config.toml");
    let c = Config::at(dir.clone());
    c.load().unwrap();
    assert!(!dir.exists());
    c.set("snaplen", "1").unwrap();
    c.save().unwrap();
    let stale = Config::at(dir.clone());
    stale.load().unwrap();
    c.switch("office").unwrap();
    c.save().unwrap();
    assert!(stale.save().is_err());
    stale.load().unwrap();
    assert_eq!(stale.profile(), "office");
    fs::write(&path, "schema_version=3").unwrap();
    assert!(c.load().is_err());
    assert!(c.save().is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "schema_version=3");
    fs::write(&path, "broken").unwrap();
    c.load().unwrap();
    assert_eq!(c.snapshot().snaplen, 1);
    assert!(c.dirty());
    assert!(c.warning().contains("backup"));
    c.save().unwrap();
    c.load().unwrap();
    assert!(c.warning().is_empty());
    assert_eq!(c.snapshot().snaplen, 1);
    fs::write(&path, vec![0; 65537]).unwrap();
    assert!(c.load().is_err());
    assert!(c.save().is_err());
}
#[test]
fn locking_and_legacy_file() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("config");
    let c = Config::at(dir.clone());
    c.save().unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("config.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    assert!(c.save().is_err());
    assert!(c.load().is_err());
    drop(lock);
    fs::write(dir.join("config.toml"), "timeout_ms=2000").unwrap();
    c.load().unwrap();
    assert!(c.dirty());
    c.save().unwrap();
    assert!(!c.dirty());
    assert_eq!(c.snapshot().timeout_ms, 2000);
}
#[cfg(unix)]
#[test]
fn refuses_symlinks() {
    use std::os::unix::fs::symlink;
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("outside");
    fs::write(&target, "iface='eth0'").unwrap();
    let dir = tmp.path().join("config");
    let c = Config::at(dir.clone());
    c.save().unwrap();
    fs::remove_file(dir.join("config.toml")).unwrap();
    symlink(&target, dir.join("config.toml")).unwrap();
    assert!(c.load().is_err());
    assert!(c.save().is_err());
    assert_eq!(fs::read_to_string(target).unwrap(), "iface='eth0'");
}

#[test]
fn autosave_transitions_and_session_only_changes() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("config");
    let c = Config::at(dir.clone());
    let reader = Config::at(dir.clone());
    c.set("autosave", "true").unwrap();
    c.set("snaplen", "42").unwrap();
    let backup = dir.join("config.toml.bak");
    let before = fs::read(&backup).unwrap();
    c.set("monitor", "true").unwrap();
    assert_eq!(fs::read(&backup).unwrap(), before);
    assert!(!c.dirty());
    reader.load().unwrap();
    assert_eq!(reader.snapshot().snaplen, 42);
    assert!(!reader.snapshot().monitor);
    c.switch("lab").unwrap();
    reader.load().unwrap();
    assert_eq!(reader.profile(), "lab");
    c.switch("default").unwrap();
    reader.load().unwrap();
    assert_eq!(reader.profile(), "default");
    c.set("autosave", "false").unwrap();
    c.set("snaplen", "100").unwrap();
    reader.load().unwrap();
    assert!(!reader.snapshot().autosave);
    assert_eq!(reader.snapshot().snaplen, 42);
    c.import_toml("autosave=true\nsnaplen=19").unwrap();
    reader.load().unwrap();
    assert_eq!(reader.snapshot().snaplen, 19);
    c.reset().unwrap();
    reader.load().unwrap();
    assert_eq!(reader.snapshot(), Settings::default());
    assert!(!c.dirty());
}

#[test]
fn manual_save_preserves_previous_backup() {
    for autosave in [false, true] {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("config");
        let c = Config::at(dir.clone());
        c.set("snaplen", "432").unwrap();
        c.set("autosave", &autosave.to_string()).unwrap();
        if !autosave {
            c.save().unwrap();
        }
        let path = dir.join("config.toml");
        let backup = dir.join("config.toml.bak");
        let previous = fs::read(&path).unwrap();
        c.set("snaplen", "4096").unwrap();
        if !autosave {
            c.save().unwrap();
        }
        assert!(!c.dirty());
        c.save().unwrap();
        assert_eq!(fs::read(&backup).unwrap(), previous);

        let edited = format!("# local annotation\n{}", fs::read_to_string(&path).unwrap());
        fs::write(&path, &edited).unwrap();
        assert!(c.save().is_err());
        c.load().unwrap();
        c.save().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        assert_eq!(fs::read(&backup).unwrap(), previous);
    }
}

#[test]
fn conflicts_leave_memory_and_backup_unchanged() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("config");
    let c = Config::at(dir.clone());
    c.set("autosave", "true").unwrap();
    let writer = Config::at(dir.clone());
    writer.load().unwrap();
    writer.set("filter", "udp").unwrap();
    let before = c.describe();
    let rev = c.revision();
    let rx = c.subscribe();
    let backup = dir.join("config.toml.bak");
    let bytes = fs::read(&backup).unwrap();
    assert!(c.set("autosave", "false").is_err());
    assert!(c.reset().is_err());
    assert!(c.switch("lab").is_err());
    assert!(c.import_toml("iface='eth0'").is_err());
    assert_eq!(c.describe(), before);
    assert_eq!(c.revision(), rev);
    assert!(rx.try_recv().is_err());
    assert_eq!(c.profiles(), ["default"]);
    assert_eq!(fs::read(&backup).unwrap(), bytes);
    c.set("monitor", "true").unwrap();
    c.load().unwrap();
    c.set("autosave", "false").unwrap();
    c.set("snaplen", "12").unwrap();
    writer.load().unwrap();
    writer.set("iface", "lo").unwrap();
    writer.save().unwrap();
    let bytes = fs::read(&backup).unwrap();
    let rev = c.revision();
    assert!(c.load().is_err());
    assert_eq!(c.revision(), rev);
    assert_eq!(c.snapshot().snaplen, 12);
    assert!(c.dirty());
    assert_eq!(fs::read(&backup).unwrap(), bytes);
    fs::write(&backup, "iface='eth1'").unwrap();
    assert!(writer.set("autosave", "true").is_err());
    assert!(!writer.snapshot().autosave);
    assert_eq!(fs::read_to_string(backup).unwrap(), "iface='eth1'");
}

#[test]
fn capture_limits_and_help() {
    let c = Config::default();
    c.set("iface", "a_b-c.123456789").unwrap();
    for invalid in ["a_b-c.1234567890", "en@1", "é", "a+b", ".", ".."] {
        assert!(c.set("iface", invalid).is_err());
    }
    c.set("iface", "").unwrap();
    assert!(c.help("iface").contains("explicit selection"));
    for key in c.keys() {
        let help = c.help(&key);
        assert!(help.contains("type:") && help.contains("apply:"));
    }
    let filter = "é".repeat(512);
    c.set("filter", &filter).unwrap();
    assert!(c.set("filter", &format!("{filter}x")).is_err());
    assert!(c.import_toml(&format!("filter='{filter}x'")).is_err());
    for value in ["'''", "\"\"\"", "# [] = {}", "\\", &filter] {
        c.set("filter", value).unwrap();
        c.import_toml(&c.export_toml()).unwrap();
        assert_eq!(c.snapshot().filter, value);
    }
}

#[test]
fn concurrent_readers_observe_complete_settings() {
    let config = Config::default();
    let threads: Vec<_> = (1..=4)
        .map(|id| {
            let shared = config.clone();
            std::thread::spawn(move || {
                for _ in 0..20 {
                    shared
                        .import_toml(&format!("iface='test{id}'\nsnaplen={id}"))
                        .unwrap();
                    let snapshot = shared.snapshot();
                    assert_eq!(snapshot.iface, format!("test{}", snapshot.snaplen));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}
