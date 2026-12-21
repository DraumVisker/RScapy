use rscapy_script::interactive_runtime::InteractiveRuntime;

#[test]
fn workspace_graphs_are_offline_and_do_not_change_edits() {
    let mut runtime = InteractiveRuntime::new();
    let result = runtime.submit(
        r#"
        let a = (IP("192.0.2.1", "192.0.2.2") / UDP(4000, 9000) / Raw("secret")).build();
        let b = (IP("192.0.2.2", "192.0.2.1") / UDP(9000, 4000) / Raw("ok")).build();
        let before = raw(a);
        a.setfieldval(0, "ttl", 10);
        a.undo();
        let packets = PacketList([a, b, a]);
        print(a.graph());
        print(packets.conversations());
        print(a.graph("svg").contains("<svg") && packets.conversations("dot").contains("digraph"));
        raw(a) == before && a.redo() && a.getfieldval("ttl") == 10
    "#,
    );
    assert!(result.success, "{}", result.output);
    assert!(result.output.contains("Raw  |  offset 28  |  6 B"));
    assert!(
        result
            .output
            .contains("192.0.2.1 → 192.0.2.2  |  UDP 4000 to 9000  |  count 2  |  #0, #2")
    );
    assert!(
        result
            .output
            .contains("192.0.2.2 → 192.0.2.1  |  UDP 9000 to 4000  |  count 1  |  #1")
    );
    assert!(result.output.trim_end().ends_with("true\ntrue"));
    assert!(!result.output.contains("secret"));
    assert!(!runtime.network_armed());
    assert!(!runtime.submit(r#"a.graph("pdf")"#).success);
    for name in ["Packet.graph", "PacketList.conversations"] {
        assert!(
            runtime
                .submit(&format!("help({name:?})"))
                .output
                .contains("svg")
        );
    }
}
