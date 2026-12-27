use rscapy_script::{interactive_runtime::InteractiveRuntime, network_api::LivePermission};

const BUILD: &str = r#"
    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("Hello")
    ).build();
"#;

#[test]
fn permission_disabled_by_default() {
    let permission = LivePermission::default();

    assert!(!permission.is_armed());
    assert!(!permission.consume());
}

#[test]
fn permission_is_single_use() {
    let permission = LivePermission::default();

    permission.arm();

    assert!(permission.consume());
    assert!(!permission.consume());
}

#[test]
fn permission_shared_between_clones() {
    let permission = LivePermission::default();

    let other = permission.clone();

    permission.arm();

    assert!(other.consume());
    assert!(!permission.is_armed());
}

#[test]
fn permission_can_be_revoked() {
    let permission = LivePermission::default();

    permission.arm();
    permission.revoke();

    assert!(!permission.consume());
}

#[test]
fn preview_is_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send_preview(pkt)");

    assert!(result.success);
    assert!(result.output.contains("PREVIEW"));
    assert!(result.output.contains("Packets: 0"));
}

#[test]
fn memory_transport_is_offline() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send_memory(pkt)");

    assert!(result.success);
    assert!(result.output.contains("MEMORY"));
    assert!(result.output.contains("Bytes: 33"));
}

#[test]
fn unarmed_live_send_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit(r#"sendp(pkt, "eth0")"#);

    assert!(!result.success);
    assert!(result.output.contains("Live transmission disabled"));
}

#[test]
fn live_permission_expires_after_submission() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    assert!(runtime.network_armed());

    assert!(runtime.submit("1+1").success);

    assert!(!runtime.network_armed());
}

#[test]
fn live_permission_expires_on_error() {
    let mut runtime = InteractiveRuntime::new();

    runtime.arm_network();

    assert!(!runtime.submit("unknown_function()").success);

    assert!(!runtime.network_armed());
}

#[test]
fn raw_ip_cannot_use_ethernet_sender() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    runtime.arm_network();

    let result = runtime.submit(r#"sendp(pkt, "eth0")"#);

    assert!(!result.success);

    assert!(result.output.contains("sendp requires an Ethernet frame"));

    assert!(!runtime.network_armed());
}

#[test]
fn layer_three_send_has_an_executable_bounded_contract() {
    let mut runtime = InteractiveRuntime::new();

    let result = runtime.submit(r#"api_status("send")"#);

    assert!(result.success);
    assert_eq!(result.output.trim(), "implemented");
    assert!(runtime.submit(BUILD).success);
    let report = runtime.submit("send(pkt, #{memory:true})");
    assert!(report.success && report.output.contains("MEMORY - no network transmission"));
    assert!(!runtime.network_armed());
}

#[test]
fn ipv4_send_unarmed_is_rejected() {
    let mut runtime = InteractiveRuntime::new();

    assert!(runtime.submit(BUILD).success);

    let result = runtime.submit("send(pkt)");

    assert!(!result.success);

    assert!(result.output.contains("Live transmission disabled"));
}

#[test]
fn unsupported_send_consumes_shared_permission() {
    let mut runtime = InteractiveRuntime::new();

    assert!(
        runtime
            .submit(r#"let v6 = (IPv6("2001:db8::1", "2001:db8::2") / UDP(1,2)).build();"#)
            .success
    );

    runtime.arm_network();

    let result = runtime.submit("send(v6)");

    assert!(!result.success);

    assert!(result.output.contains("requires raw IPv4"));

    runtime.arm_network();

    let result = runtime.submit(r#"try { send(v6); } catch (err) { print(err); } sendp(v6, "lo")"#);

    assert!(!result.success);

    assert!(result.output.contains("Live transmission disabled"));
}

#[test]
fn background_sends_share_one_shot_permission_and_reject_invalid_frames() {
    let mut runtime = InteractiveRuntime::new();
    assert!(runtime.submit(BUILD).success);
    for command in ["send_async(pkt)", r#"sendp_async(pkt, "lo")"#] {
        let result = runtime.submit(command);
        assert!(!result.success && result.output.contains("Live transmission disabled"));
    }
    runtime.arm_network();
    let result =
        runtime.submit(r#"try { sendp_async(pkt, "lo"); } catch (e) {} sendp_async(pkt, "lo")"#);
    assert!(!result.success && result.output.contains("Live transmission disabled"));
    assert_eq!(runtime.submit("send_status()").output.trim(), "Idle");
}

#[test]
fn recording_continues_across_history_edits_and_memory_send() {
    use rscapy_pcap::{
        archive::ArchiveReader,
        continuous::{
            CaptureConfig, CaptureEvent, CapturePolicy, CaptureSource, CaptureState,
            ContinuousCapture,
        },
        reader::CaptureRecord,
    };
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };
    struct Feed(mpsc::Receiver<CaptureRecord>);
    impl CaptureSource for Feed {
        fn link_type(&self) -> i32 {
            101
        }
        fn poll(&mut self) -> Result<CaptureEvent, String> {
            Ok(match self.0.try_recv() {
                Ok(record) => CaptureEvent::Record(record),
                Err(mpsc::TryRecvError::Empty) => CaptureEvent::Idle,
                Err(_) => CaptureEvent::End,
            })
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("session.pcapng");
    let config = CaptureConfig {
        interface: "synthetic".into(),
        filter: String::new(),
        output: output.clone(),
    };
    let mut policy = CapturePolicy {
        queue_capacity: 1,
        ..Default::default()
    };
    policy.archive.rotate_packets = Some(512);
    let (tx, rx) = mpsc::channel();
    let mut capture = ContinuousCapture::from_source(config, policy, Feed(rx)).unwrap();
    let data = rscapy_script::evaluator::ScriptEngine::new()
        .eval(&format!("{BUILD} raw(pkt)"))
        .unwrap()
        .cast::<rhai::Blob>();
    let original = CaptureRecord {
        seconds: 1,
        microseconds: 0,
        link_type: 101,
        original_length: data.len() as u32,
        captured_length: data.len() as u32,
        data,
    };
    let feed = |count| {
        let target = capture.statistics().unwrap().saved_packets + count;
        for _ in 0..count {
            tx.send(original.clone()).unwrap();
        }
        let start = Instant::now();
        loop {
            let stats = capture.statistics().unwrap();
            if stats.saved_packets == target {
                return stats;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{stats:?}");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let first = feed(513);
    assert_eq!(first.archive_files, 2);
    assert_eq!(capture.recent().unwrap()[0].sequence, 2);
    let mut history =
        ArchiveReader::snapshot(&output, first.archive_files, first.saved_packets, || false)
            .unwrap();
    let mut runtime = InteractiveRuntime::new();
    runtime
        .inspect_live_record(&history.read(0).unwrap())
        .unwrap();
    let edit=runtime.submit(r#"selected_packet.setfieldval(1, "dport", 9001); selected_packet.normalize(); selected_packet.getfieldval(1,"dport")"#);
    assert_eq!(edit.output.trim(), "9001");
    let check = runtime.submit("selected_packet.show()");
    assert!(
        check.output.contains("TRANSPORT_CHECKSUM_VALID"),
        "{}",
        check.output
    );
    let report = runtime.submit("send_memory(selected_packet)");
    assert!(report.success && report.output.contains("MEMORY"));
    assert_eq!(feed(512).state, CaptureState::Running);
    assert_eq!(history.len(), 513);
    assert_eq!(history.read(0).unwrap().data, original.data);
    capture.stop();
    capture.stop();
    let stats = capture.join().unwrap();
    assert_eq!(stats.state, CaptureState::Completed);
    assert_eq!(
        (stats.packets, stats.saved_packets, stats.archive_files),
        (1025, 1025, 3)
    );
    let mut archive = ArchiveReader::open(&output, 3).unwrap();
    assert_eq!(archive.read(0).unwrap().data, original.data);
    assert_eq!(archive.read(1024).unwrap().data, original.data);
}

#[test]
fn recording_restriction_never_grants_new_permissions() {
    let mut rt = InteractiveRuntime::new();
    assert!(rt.submit(BUILD).success);
    rt.restrict_to_background_send();
    assert!(!rt.network_armed());
    rt.arm_network();
    rt.restrict_to_background_send();
    assert!(!rt.consume_capture_permission());
    assert!(!rt.network_armed());
    rt.arm_network();
    rt.restrict_to_background_send();
    let result =
        rt.submit(r#"try { sendp(pkt, "lo"); } catch (e) { print(e); } sendp_async(pkt, "lo")"#);
    assert!(!result.success);
    assert!(
        !result.output.contains("requires an Ethernet frame"),
        "{}",
        result.output
    );
    assert!(result.output.contains("Live transmission disabled"));
    rt.arm_network();
    rt.restrict_to_background_send();
    let result = rt.submit(r#"sendp_async(pkt, "lo")"#);
    assert!(result.output.contains("requires an Ethernet frame"));
    assert!(!rt.network_armed());
}
