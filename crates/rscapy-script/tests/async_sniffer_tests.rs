use rscapy_pcap::ngwriter::PcapNgWriter;
use rscapy_script::{
    api_inventory, evaluator::ScriptEngine, interactive_runtime::InteractiveRuntime,
};

fn fixture(records: u64) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.pcapng");
    let data = ScriptEngine::new()
        .eval(r#"raw((IP("192.0.2.1", "192.0.2.2") / UDP(42, 9000)).build())"#)
        .unwrap()
        .cast::<rhai::Blob>();
    let mut writer = PcapNgWriter::new(std::fs::File::create(&path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    for i in 1..=records {
        writer.packet(link, i * 1_000_000, 90, &data).unwrap();
    }
    writer.finish().unwrap();
    (dir, format!("let path = {path:?};"))
}

#[test]
fn replay_preserves_interface_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.pcapng");
    let records = [(0, 100, 60), (1, 200, 60), (0, 300, 75)];
    let encode = |records: &[(u32, u64, u32)]| {
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        for _ in 0..2 {
            writer.add_interface(1, 65535).unwrap();
        }
        for &(id, time, wirelen) in records {
            writer.packet(id, time, wirelen, &[0; 60]).unwrap();
        }
        writer.finish().unwrap()
    };
    std::fs::write(&path, encode(&records)).unwrap();
    for (script, expected) in [
        ("sniff(cap)", &records[..]),
        (
            "sniff(#{offline:path,lfilter:|p| p.time_micros>100,count:1})",
            &records[1..2],
        ),
        (
            "let s=AsyncSniffer(#{offline:cap,interval_ms:1,count:2}); s.start(); s.join(2000)",
            &records[..2],
        ),
        (
            "sniff_start(#{offline:cap}); sniff_collect(0)",
            &records[..],
        ),
        ("sniff_start(cap,0); sniff_collect(2000)", &records[..]),
    ] {
        let capture = ScriptEngine::new()
            .eval(&format!(
                "let path={path:?}; let cap=rdpcap(path); {script}"
            ))
            .unwrap()
            .cast::<rscapy_pcap::collection::CaptureCollection>();
        let mut out = Vec::new();
        capture
            .write_pcapng_to(&mut out, &Default::default())
            .unwrap();
        assert_eq!(out, encode(expected), "{script}");
        let classic = dir.path().join("lossy.pcap");
        assert!(
            capture
                .write_pcap(&classic)
                .unwrap_err()
                .contains("interface IDs")
        );
        assert!(!classic.exists());
    }
}

#[test]
fn offline_callbacks_and_cached_results() {
    let (_dir, setup) = fixture(5);
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(
        &(setup
            + r#"
        let s = AsyncSniffer(#{offline: path, started_callback: || print("started"),
            lfilter: |p| p.time > 1.0, prn: |p| p.time_micros,
            stop_filter: |p| p.time == 3.0});
        let alias = s;
        print(s.status());
        s.start();
        let capture = alias.join();
        s.status() == "Completed" && !s.running && s.count == 2 &&
        capture.length == 2 && capture[0].time == 2.0 && capture[0].wirelen == 90 &&
        s.results[1].time == 3.0 && s.stop().length == 2 && s.join(0).length == 2
    "#),
    );
    assert!(result.success, "{}", result.output);
    assert_eq!(
        result.output.trim(),
        "Idle\nstarted\n2000000\n3000000\ntrue"
    );
    assert_eq!(runtime.capture_job_status(), "Idle");
}

#[test]
fn collection_count_after_filter_and_no_storage() {
    let (_dir, setup) = fixture(5);
    let result = ScriptEngine::new()
        .eval(
            &(setup
                + r#"
        let seen = [];
        let s = AsyncSniffer(#{offline: rdpcap(path), store: false, count: 2,
            filter: |p| p.time > 1.0, prn: |p| { seen.push(p.time); }});
        let before = s.results == ();
        s.start();
        s.start();
        before && seen == [2.0, 3.0, 2.0, 3.0] && s.count == 2 && s.join().length == 0
    "#),
        )
        .unwrap();
    assert!(result.as_bool().unwrap());
}

#[test]
fn bounded_prefix_and_callback_error() {
    let (_dir, setup) = fixture(33);
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(
        &(setup
            + r#"
        let s = AsyncSniffer(#{offline: path}); s.start(); s.results.length
    "#),
    );
    assert_eq!(result.output.trim(), "32");
    let result = runtime
        .submit(r#"let bad = AsyncSniffer(#{offline: path, stop_filter: |p| 1}); bad.start();"#);
    assert!(!result.success);
    assert_eq!(runtime.submit("bad.status()").output.trim(), "Failed");
    assert_eq!(runtime.submit("bad.results == ()").output.trim(), "true");
}

#[test]
fn invalid_options_and_idle_operations_are_rejected() {
    let mut runtime = InteractiveRuntime::new();
    for options in [
        "",
        "offline: 1",
        "offline: path, count: 0",
        "offline: path, count: 33",
        "offline: path, filter: \"udp\"",
        "offline: path, iface: \"lo\"",
        "offline: path, store: 1",
        "offline: path, typo: true",
        "iface: \"lo\"",
    ] {
        assert!(
            !runtime
                .submit(&format!("let path = \"x\"; AsyncSniffer(#{{{options}}})"))
                .success,
            "{options}"
        );
    }
    assert!(
        runtime
            .submit(r#"let s = AsyncSniffer(#{offline: "x"});"#)
            .success
    );
    for op in ["s.stop()", "s.join()", "s.join(-1)", "s.join(2001)"] {
        assert!(!runtime.submit(op).success);
    }
}

#[test]
fn live_start_uses_existing_one_shot_gate() {
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(r#"let s = AsyncSniffer("lo", "", 1, 100); s.start()"#);
    assert!(
        result.output.contains("Live capture disabled"),
        "{}",
        result.output
    );
    runtime.arm_network();
    let result = runtime.submit(
        r#"
        let bad = AsyncSniffer(#{iface: "lo", filter: "udp", count: 0, timeout_ms: 100});
        try { bad.start(); } catch (e) { print(e); }
        sniff_start("lo", "", 0, 100)
    "#,
    );
    assert!(
        result.output.contains("Capture requires"),
        "{}",
        result.output
    );
    assert!(result.output.contains("Live capture disabled"));
    assert_eq!(runtime.capture_job_status(), "Idle");
}

#[test]
fn closures_survive_separate_submissions() {
    let (_dir, setup) = fixture(3);
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(
        &(setup
            + r#"
        let min_time = 1.0;
        let s = AsyncSniffer(#{offline: path, lfilter: |p| p.time > min_time,
            prn: |p| print(p.time_micros), count: 1});
    "#),
    );
    assert!(result.success, "{}", result.output);
    let result = runtime.submit("s.start();");
    assert_eq!(result.output.trim(), "2000000");
    assert_eq!(runtime.submit("s.stop(false).length").output.trim(), "1");
}

#[test]
fn nested_callbacks_fail_without_poisoning_future_runs() {
    let (_dir, setup) = fixture(1);
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(
        &(setup
            + r#"
        let inner = AsyncSniffer(#{offline: path, lfilter: |p| true});
        let outer = AsyncSniffer(#{offline: path, prn: |p| inner.start()});
        outer.start();
    "#),
    );
    assert!(!result.success);
    assert!(
        result.output.contains("Nested sniffer callbacks"),
        "{}",
        result.output
    );
    assert_eq!(
        runtime.submit("inner.start(); inner.count").output.trim(),
        "1"
    );
}

#[test]
fn discoverable_lifecycle() {
    let runtime = InteractiveRuntime::new();
    let names = runtime.complete("AsyncSniffer");
    for suffix in [
        "", ".start", ".join", ".stop", ".status", ".results", ".running", ".count",
    ] {
        let name = format!("AsyncSniffer{suffix}");
        assert!(names.contains(&name), "{name}");
        assert!(api_inventory::user_help_topic(&name).is_ok());
    }
}

#[test]
fn stored_callbacks_share_one_budget_per_submission() {
    let (_dir, setup) = fixture(32);
    let setup = setup
        + r#"
        fn work(p) { let total=0; for i in 0..2000 { total += i; } total > 0 }
        let small=AsyncSniffer(#{offline:path, count:1, lfilter:Fn("work")});
        let large=AsyncSniffer(#{offline:path, lfilter:Fn("work")});
    "#;
    let single = "small.start(); small.count";
    let repeated = "for i in 0..32 { small.start(); }";
    let mut rt = InteractiveRuntime::new();
    let init = rt.submit(&setup);
    assert!(init.success, "{}", init.output);
    assert_eq!(rt.submit(single).output.trim(), "1");
    for script in ["large.start()", repeated] {
        let failure = rt.submit(script);
        assert!(
            !failure.success && failure.output.contains("terminated"),
            "{}",
            failure.output
        );
        assert!(!rt.network_armed());
        assert_eq!(rt.submit(single).output.trim(), "1");
    }
    assert_eq!(rt.submit("large.status()").output.trim(), "Failed");
    let mut engine = ScriptEngine::new();
    let _ = engine.eval(&setup).unwrap();
    for script in ["large.start()", repeated] {
        let err = engine.eval(script).unwrap_err();
        assert!(err.contains("terminated"), "{err}");
        assert_eq!(engine.eval(single).unwrap().as_int().unwrap(), 1);
    }
}

#[test]
fn background_replay_filters_on_join_and_caches_once() {
    let (_dir, setup) = fixture(4);
    let mut rt = InteractiveRuntime::new();
    let result = rt.submit(
        &(setup
            + r#"
        let s=AsyncSniffer(#{offline:path,interval_ms:0,count:2,
            started_callback:|| print("started"), lfilter:|p| p.time>1.0,
            prn:|p| print(p.time_micros), stop_filter:|p| p.time==3.0});
        let alias=s; s.start();"#),
    );
    assert!(result.success, "{}", result.output);
    assert_eq!(result.output.trim(), "started");
    assert!(!rt.submit("alias.start()").success);
    assert!(!rt.submit("s.join(-1)").success);
    let joined =
        rt.submit("let batch=alias.join(); batch.length==2 && s.count==2 && batch[1].time==3.0");
    assert_eq!(joined.output.trim(), "2000000\n3000000\ntrue");
    assert_eq!(
        rt.submit("s.stop(false).length==2 && s.join(0).length==2")
            .output
            .trim(),
        "true"
    );
    assert_eq!(rt.capture_job_status(), "Idle");
    assert!(!rt.network_armed());
}

#[test]
fn pending_cancel_and_stale_handle_share_the_controller() {
    let mut rt = InteractiveRuntime::new();
    let result = rt.submit(
        r#"let p=(IP()/UDP()).build(); let cap=sniff(p);
        let s=AsyncSniffer(#{offline:cap,interval_ms:2000}); s.start();
        s.join(0)==() && s.running && s.results==()"#,
    );
    assert_eq!(result.output.trim(), "true");
    assert!(!rt.submit("sniff_start(cap,0)").success);
    assert_eq!(
        rt.submit("s.stop(false); s.join().length").output.trim(),
        "0"
    );
    assert_eq!(
        rt.submit("s.start(); sniff_cancel(); sniff_collect(2000).length")
            .output
            .trim(),
        "0"
    );
    assert_eq!(
        rt.submit(r#"sniff_start(cap,0); s.status()=="Collected""#)
            .output
            .trim(),
        "true"
    );
    for cmd in ["s.stop()", "s.join()"] {
        assert!(!rt.submit(cmd).success);
    }
    assert_eq!(
        rt.submit("raw(sniff_collect(2000)[0])==raw(p)")
            .output
            .trim(),
        "true"
    );
    assert!(!rt.submit("sniff_collect()").success);
    assert!(!rt.network_armed());
}

#[test]
fn direct_sniff_and_worker_limits_are_fail_closed() {
    let mut rt = InteractiveRuntime::new();
    let r = rt.submit(
        r#"let p=(IP()/UDP()).build(); let l=PacketList([p,p]); let c=sniff(l);
        sniff(p).length==1 && sniff(c,1).length==1 && sniff(l,2).length==2 && raw(c[1])==raw(p)"#,
    );
    assert_eq!(r.output.trim(), "true");
    for cmd in [
        "sniff(c,0)",
        "sniff(l,33)",
        "sniff(p,-1)",
        "sniff_start(c,-1)",
        "sniff_start(c,1001)",
        "sniff(#{offline:c,interval_ms:1})",
        "AsyncSniffer(#{offline:c,interval_ms:-1})",
        "AsyncSniffer(#{offline:c,interval_ms:2001})",
        "AsyncSniffer(#{offline:c,interval_ms:true})",
        r#"AsyncSniffer(#{iface:"lo",timeout_ms:1,interval_ms:0})"#,
        "let bad=AsyncSniffer(#{offline:c,interval_ms:1001}); bad.start()",
    ] {
        assert!(!rt.submit(cmd).success, "{cmd}");
        assert_eq!(rt.capture_job_status(), "Idle");
        assert!(!rt.network_armed());
    }
    assert!(
        rt.submit(
            "let fail=AsyncSniffer(#{offline:l,interval_ms:0,prn:|p| {throw 1;}}); fail.start();"
        )
        .success
    );
    assert!(!rt.submit("fail.join()").success);
    assert_eq!(rt.submit(r#"fail.status()=="Failed" && fail.results==() && fail.count==0 && sniff_status()=="Idle""#).output.trim(),"true");
}
