use rscapy_script::{
    config::Config,
    evaluator::ScriptEngine,
    interactive_runtime::{InteractiveRuntime, MAX_SOURCE},
};

#[test]
fn typed_properties_share_settings_but_not_permissions() {
    let mut engine = ScriptEngine::new();
    let mut runtime = InteractiveRuntime::with_config(engine.config());
    let result = engine
        .eval(
            r#"
        conf.iface = "test0";
        conf.filter = "udp";
        conf.snaplen = 4096;
        conf.timeout_ms = 250;
        conf.monitor = true;
        conf.autosave = false;
        conf.iface == "test0" && conf.filter == "udp" && conf.snaplen + 1 == 4097
            && conf.timeout_ms == 250 && conf.monitor && !conf.autosave
    "#,
        )
        .unwrap();
    assert!(result.as_bool().unwrap());
    assert_eq!(runtime.submit("conf.iface").output.trim(), "test0");
    assert!(runtime.submit("conf.history_limit = 5").success);
    assert_eq!(engine.config().snapshot().history_limit, 5);
    assert!(!runtime.network_armed());
    assert_eq!(ScriptEngine::new().config().snapshot().history_limit, 100);
}

#[test]
fn display_properties_are_typed_and_complete() {
    let mut runtime = InteractiveRuntime::with_config(Config::default());
    for key in ["conf.verbose", "conf.theme"] {
        assert!(runtime.complete("conf.").iter().any(|name| name == key));
    }
    let result = runtime.submit(r#"conf.verbose = 3; conf.theme = "monochrome"; conf.verbose + 1"#);
    assert_eq!(result.output.trim(), "4");
    assert_eq!(runtime.submit("conf.theme").output.trim(), "monochrome");
    assert!(runtime.submit(r#"conf.theme = "dracula""#).success);
    for invalid in [
        "conf.verbose = -1",
        "conf.verbose = 4",
        "conf.verbose = true",
        "conf.theme = 1",
        r#"conf.theme = "unknown""#,
    ] {
        assert!(!runtime.submit(invalid).success, "{invalid}");
    }
    let settings = runtime.config().snapshot();
    assert_eq!(settings.verbose, 3);
    assert_eq!(settings.theme, "dracula");
}

#[test]
fn readonly_catalog_and_invalid_assignments_revoke_grants() {
    let mut runtime = InteractiveRuntime::with_config(Config::default());
    for key in [
        "version", "ifaces", "layers", "commands", "route", "route6", "wireless",
    ] {
        let property = format!("conf.{key}");
        assert!(runtime.complete("conf.").contains(&property));
        assert!(runtime.submit(&property).success, "{property}");
        runtime.arm_network();
        assert!(!runtime.submit(&format!("{property} = \"x\"")).success);
        assert!(!runtime.network_armed());
    }
    let original = runtime.config().export_toml();
    for source in [
        "conf.monitor = 1",
        "conf.snaplen = -1",
        "conf.history_limit = \"5\"",
        "conf.unknown = true",
        "conf.",
        &"x".repeat(MAX_SOURCE + 1),
    ] {
        runtime.arm_network();
        assert!(!runtime.submit(source).success);
        assert!(!runtime.network_armed());
    }
    assert_eq!(runtime.config().export_toml(), original);
    runtime.arm_network();
    assert!(runtime.submit("conf").success);
    assert!(!runtime.network_armed());
}

#[test]
fn history_shrinks_on_the_submission_that_changes_it() {
    let mut runtime = InteractiveRuntime::with_config(Config::default());
    for n in 0..6 {
        runtime.submit(&n.to_string());
    }
    assert!(runtime.submit("conf.history_limit = 2").success);
    assert_eq!(runtime.history().len(), 2);
    assert_eq!(runtime.history()[0].source, "5");
    runtime.config().set("history_limit", "1").unwrap();
    assert!(!runtime.submit("conf.missing").success);
    assert_eq!(runtime.history().len(), 1);
    assert!(!runtime.history()[0].success);
    assert!(
        runtime
            .complete("conf.h")
            .contains(&"conf.history_limit".to_string())
    );
}

#[test]
fn management_methods_match_the_memory_backend() {
    let mut engine = ScriptEngine::new();
    let config = engine.config();
    for (script, expected) in [
        ("conf.profile()", config.profile()),
        ("conf.warning()", config.warning()),
        ("conf.dirty()", config.dirty().to_string()),
        ("conf.revision()", config.revision().to_string()),
        ("conf.profiles().len()", config.profiles().len().to_string()),
    ] {
        assert_eq!(engine.eval(script).unwrap().to_string(), expected);
    }
    assert!(
        engine
            .eval("conf.keys().contains(\"iface\")")
            .unwrap()
            .as_bool()
            .unwrap()
    );
    assert!(engine.eval("conf.switch_profile(\"../invalid\")").is_err());
    for (script, expected) in [
        ("conf.save()", Config::default().save()),
        ("conf.load()", Config::default().load()),
    ] {
        let mut engine = ScriptEngine::new();
        match expected {
            Ok(()) => assert!(engine.eval(script).unwrap().is_unit()),
            Err(message) => assert!(engine.eval(script).unwrap_err().contains(&message)),
        }
    }
    assert!(engine.eval("conf.history_limit = 5; conf.reset()").is_ok());
    assert_eq!(config.snapshot().history_limit, 100);
}

#[test]
fn display_help_and_toml_round_trip_use_the_same_handle() {
    let config = Config::default();
    let mut engine = ScriptEngine::with_config(config.clone());
    let mut runtime = InteractiveRuntime::with_config(config.clone());
    assert_eq!(
        runtime.submit("conf").output.trim(),
        config.describe().trim()
    );
    assert_eq!(
        runtime.submit("print(conf)").output.trim(),
        config.describe().trim()
    );
    for (script, expected) in [
        ("conf", config.describe()),
        ("conf.help(\"iface\")", config.help("iface")),
        ("conf.search(\"filter\")", config.search("filter")),
        ("conf.diff()", config.diff()),
        ("conf.export_toml()", config.export_toml()),
    ] {
        assert_eq!(engine.eval(script).unwrap().to_string(), expected);
    }
    let original = config.export_toml();
    let _ = engine
        .eval("let saved = conf.export_toml(); conf.history_limit = 8; conf.import_toml(saved)")
        .unwrap();
    assert_eq!(config.export_toml(), original);
    assert!(engine.eval(r#"conf.import_toml("[")"#).is_err());
    assert_eq!(config.export_toml(), original);
}

#[test]
fn catalog_matches_real_subsystems() {
    let mut engine = ScriptEngine::new();
    for (key, needle) in [
        ("version", env!("CARGO_PKG_VERSION")),
        ("layers", "dot11"),
        ("commands", "sniff("),
        ("wireless", "capture permission unverified"),
    ] {
        if key == "wireless" && !cfg!(target_os = "linux") {
            continue;
        }
        let value = engine.eval(&format!("conf.{key}")).unwrap().to_string();
        assert!(value.contains(needle), "{key}");
        assert!(engine.config().help(key).contains("read-only"));
    }
    #[cfg(target_os = "linux")]
    for (key, path) in [
        ("route", "/proc/net/route"),
        ("route6", "/proc/net/ipv6_route"),
    ] {
        if let Ok(data) = std::fs::read_to_string(path)
            && data.len() <= 65536
        {
            let value = engine.eval(&format!("conf.{key}")).unwrap().to_string();
            assert_eq!(
                data.lines()
                    .next()
                    .map(|line| line.split_whitespace().count()),
                value
                    .lines()
                    .next()
                    .map(|line| line.split_whitespace().count())
            );
        }
    }
}

#[test]
fn configured_capture_fails_closed_and_consumes_only_one_grant() {
    let mut runtime = InteractiveRuntime::with_config(Config::default());
    assert!(
        runtime
            .submit("conf.monitor=true; conf.snaplen=256; conf.iface=\"\";")
            .success
    );
    assert!(runtime.submit("sniff(1)").output.contains("disabled"));
    runtime.arm_network();
    assert!(
        runtime
            .submit("sniff(1)")
            .output
            .contains("Invalid interface")
    );
    assert!(!runtime.network_armed());
    assert!(runtime.submit("sniff(1)").output.contains("disabled"));
}
