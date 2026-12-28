use rscapy_pcap::ngwriter::PcapNgWriter;
use rscapy_script::{evaluator::ScriptEngine, interactive_runtime::InteractiveRuntime};
use std::fs;

const PAIR: &str = r#"
    let a = (IP("192.0.2.1", "192.0.2.2") / UDP(4000, 9000) / Raw("secret")).build();
    let b = (IP("192.0.2.2", "192.0.2.1") / UDP(9000, 4000) / Raw("ok")).build();
    a.set(0, "ttl", 12);
    b.set(0, "ttl", 20);
"#;

fn run(runtime: &mut InteractiveRuntime, source: &str) -> String {
    let result = runtime.submit(source);
    assert!(result.success, "{source}: {}", result.output);
    result.output.trim().to_owned()
}

fn capture_runtime() -> InteractiveRuntime {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pair.pcapng");
    let mut engine = ScriptEngine::new();
    let _ = engine.eval(PAIR).unwrap();
    let mut writer = PcapNgWriter::new(fs::File::create(&path).unwrap()).unwrap();
    let link = writer.add_interface(101, 65535).unwrap();
    for (time, source) in [(1_000_000, "raw(a)"), (1_500_000, "raw(b)")] {
        let bytes = engine.eval(source).unwrap().cast::<rhai::Blob>();
        writer
            .packet(link, time, bytes.len().try_into().unwrap(), &bytes)
            .unwrap();
    }
    writer.finish().unwrap();
    let mut runtime = InteractiveRuntime::new();
    run(&mut runtime, &format!("let capture = rdpcap({path:?});"));
    runtime
}

#[test]
fn plot_overloads_preserve_field_order_and_difference_indices() {
    let mut rt = InteractiveRuntime::new();
    run(
        &mut rt,
        &format!("{PAIR} let packets = PacketList([a, b]);"),
    );
    for (call, samples) in [
        ("plot()", "34 30"),
        ("diffplot()", "NA -4"),
        (r#"plot("ttl")"#, "12 20"),
        (r#"diffplot("ttl")"#, "NA 8"),
    ] {
        let text = run(&mut rt, &format!("packets.{call}"));
        assert_eq!(text.lines().last(), Some(samples), "{call}: {text}");
    }
    let multi = run(&mut rt, r#"packets.multiplot(["ttl", "length"])"#);
    assert_eq!(
        multi.lines().skip(2).step_by(2).collect::<Vec<_>>(),
        ["12 20", "34 30"]
    );
    for (call, sample) in [
        (r#"plot("ttl", "svg")"#, "<title>1: 20</title>"),
        (r#"diffplot("ttl", "svg")"#, "<title>1: 8</title>"),
        (
            r#"multiplot(["ttl", "length"], "svg")"#,
            "<title>1: 30</title>",
        ),
    ] {
        let svg = run(&mut rt, &format!("packets.{call}"));
        assert!(
            svg.starts_with("<svg") && svg.contains(sample),
            "{call}: {svg}"
        );
    }
}

#[test]
fn distributions_and_rates_use_packet_lengths_and_capture_time() {
    let mut rt = capture_runtime();
    run(&mut rt, "let packets = PacketList(capture);");
    let protocols = run(&mut rt, "packets.protocols()");
    assert!(
        protocols.lines().any(|line| line
            .to_lowercase()
            .split_whitespace()
            .take(2)
            .eq(["udp", "2"])),
        "{protocols}"
    );
    let histogram = run(&mut rt, "packets.histogram(16)");
    let bins: Vec<_> = histogram
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().take(2).collect::<Vec<_>>())
        .collect();
    assert_eq!(bins, [["0-15", "0"], ["16-31", "1"], ["32-47", "1"]]);
    let rates = run(&mut rt, "packets.bandwidth(250)");
    assert!(rates.lines().any(|line| line == "136 0 120"), "{rates}");
    assert!(rates.ends_with("4 0 4"), "{rates}");
    assert!(
        run(&mut rt, "packets.bandwidth()")
            .lines()
            .any(|line| line == "64")
    );
    assert!(run(&mut rt, r#"packets.histogram(16, "svg")"#).contains("<title>32-47: 1</title>"));
    assert!(run(&mut rt, r#"packets.bandwidth(250, "svg")"#).contains("<title>2: 120</title>"));
}

#[test]
fn relations_preserve_direction_elapsed_time_and_event_roles() {
    let mut rt = capture_runtime();
    run(&mut rt, "let packets = PacketList(capture);");
    let timeline = run(&mut rt, "packets.timeline()");
    assert!(
        timeline.contains("#1  1500000 us  (+500000 us)  30 B  |  192.0.2.2 → 192.0.2.1"),
        "{timeline}"
    );
    let sequence = run(&mut rt, "packets.sequence()");
    for expected in [
        "1 sessions / 0 skipped",
        "192.0.2.1:4000",
        "192.0.2.2:9000",
        "→ #0",
        "← #1",
    ] {
        assert!(sequence.contains(expected), "{sequence}");
    }
    let dot = run(&mut rt, r#"packets.afterglow("dot")"#);
    for edge in ["s0 -> e0", "e0 -> d0", "s1 -> e1", "e1 -> d1"] {
        assert!(dot.contains(edge), "{dot}");
    }
    for (method, title) in [
        ("afterglow", "Afterglow / 2 events"),
        ("sequence", "Sequence / 1 sessions"),
        ("timeline", "Timeline / 2 packets"),
        ("histogram", "Packet size histogram"),
        ("bandwidth", "Bandwidth"),
        ("protocols", "Protocol distribution"),
    ] {
        let svg = run(&mut rt, &format!(r#"packets.{method}("svg")"#));
        assert!(
            svg.starts_with("<svg") && svg.contains(title) && svg.ends_with("</svg>"),
            "{method}: {svg}"
        );
        assert!(!svg.contains("secret"));
    }
}

#[test]
fn malformed_arguments_surface_adapter_errors() {
    let mut rt = InteractiveRuntime::new();
    run(
        &mut rt,
        &format!("{PAIR} let packets = PacketList([a, b]);"),
    );
    for (call, reason) in [
        ("multiplot([])", "1–8 field names"),
        ("multiplot([1,2,3,4,5,6,7,8,9])", "1–8 field names"),
        (r#"multiplot(["ttl", 42])"#, "Expected a field name"),
        (r#"multiplot(["ttl,length"])"#, "Expected a field name"),
        (r#"multiplot([""])"#, "Expected a field name"),
        (r#"plot("not_a_field")"#, "No values for"),
        (r#"diffplot("_private")"#, "public field name"),
        ("histogram(-1)", "positive bin width"),
        ("histogram(0)", "Bin width must be positive"),
        ("bandwidth(-1)", "positive interval"),
        ("bandwidth(0)", "Invalid bandwidth interval"),
        (r#"timeline("dot")"#, "Expected timeline format"),
        (r#"plot("length", "pdf")"#, "Expected svg or text"),
    ] {
        let result = rt.submit(&format!("packets.{call}"));
        assert!(
            !result.success && result.output.contains(reason),
            "{call}: {}",
            result.output
        );
    }
}

#[test]
fn layout_exports_write_complete_documents_without_payload_or_packet_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = InteractiveRuntime::new();
    run(&mut rt, PAIR);
    let before = rt.hex("a").unwrap();
    for (method, header) in [("pdfdump", "%PDF-"), ("psdump", "%!PS-Adobe-")] {
        let path = dir.path().join(method);
        run(&mut rt, &format!("a.{method}({path:?});"));
        let document = fs::read_to_string(path).unwrap();
        assert!(document.starts_with(header) && document.trim_end().ends_with("%%EOF"));
        assert!(document.contains("byte 20 / 8 bytes"));
        assert!(!document.contains("secret"));
        assert!(!rt.submit(&format!("a.{method}({:?});", dir.path())).success);
    }
    assert_eq!(rt.hex("a").unwrap(), before);
}

#[test]
fn previews_respect_capture_selection_and_list_precedence_without_submitting_code() {
    let mut rt = capture_runtime();
    assert_eq!(rt.capture_count(), 2);
    let first = rt.graph_preview("layers").unwrap();
    assert!(first.contains("6 B"));
    rt.select_capture_packet(1).unwrap();
    let selected = rt.hex("selected_packet").unwrap();
    let layers = rt.graph_preview("layers").unwrap();
    assert_ne!(layers, first);
    assert_eq!(
        rt.graph_export("layers", "svg").unwrap().trim(),
        run(&mut rt, "selected_packet.graph(\"svg\")")
    );
    assert_eq!(layers.trim(), run(&mut rt, "selected_packet.graph()"));
    assert!(rt.graph_preview("timeline").unwrap().contains("2 packets"));
    run(&mut rt, "let packets = PacketList([capture[0]]);");
    for mode in [
        "length",
        "protocols",
        "histogram",
        "bandwidth",
        "afterglow",
        "sequence",
        "timeline",
        "conversations",
    ] {
        let method = if mode == "length" { "plot" } else { mode };
        let expected = run(&mut rt, &format!("packets.{method}()"));
        let history = rt.history().len();
        assert_eq!(rt.graph_preview(mode).unwrap().trim(), expected, "{mode}");
        assert!(rt.graph_export(mode, "svg").unwrap().contains("<svg"));
        assert_eq!(rt.history().len(), history);
    }
    assert!(rt.graph_preview("unknown").is_err());
    assert!(rt.select_capture_packet(2).is_err());
    assert_eq!(rt.inspection_target(), "selected_packet");
    assert_eq!(rt.hex("selected_packet").unwrap(), selected);
    assert_eq!(rt.graph_preview("layers").unwrap(), layers);
    assert!(!rt.network_armed());
}

#[test]
fn preview_falls_back_to_the_inspection_target() {
    let mut rt = InteractiveRuntime::new();
    assert!(rt.graph_preview("layers").is_err());
    run(
        &mut rt,
        &format!(r#"{PAIR} let pkt = a; let inspect_target = "b";"#),
    );
    assert_eq!(
        rt.graph_preview("length").unwrap().trim().lines().last(),
        Some("30")
    );
    assert_eq!(
        rt.graph_preview("layers").unwrap().trim(),
        run(&mut rt, "b.graph()")
    );
}
