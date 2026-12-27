use rhai::{Engine, Scope};
use rscapy_packet::standard::construction::ipv4_udp;
use rscapy_pcap::{collection::CaptureCollection, reader::CaptureRecord};
use rscapy_script::{packet_api, packet_list::NativePacketList};

// Repeated IDs have identical wire images but distinct capture timestamps.
fn capture(ids: impl IntoIterator<Item = u8>) -> CaptureCollection {
    let mut input = CaptureCollection::default();
    for (i, id) in ids.into_iter().enumerate() {
        let data = ipv4_udp(
            [192, 0, 2, 1].into(),
            [198, 51, 100, 2].into(),
            49152,
            9000 + u16::from(id),
            &[id],
        )
        .unwrap();
        input
            .push(CaptureRecord {
                seconds: 0,
                microseconds: i as i64,
                link_type: 101,
                captured_length: data.len() as u32,
                original_length: data.len() as u32,
                data,
            })
            .unwrap();
    }
    input
}

fn offline(input: CaptureCollection) -> (Engine, Scope<'static>) {
    let mut engine = Engine::new();
    packet_api::register(&mut engine);
    let mut scope = Scope::new();
    scope.push("input", input);
    (engine, scope)
}

fn check(input: CaptureCollection, script: &str) {
    let (engine, mut scope) = offline(input);
    assert!(
        engine.eval_with_scope::<bool>(&mut scope, script).unwrap(),
        "{script}"
    );
}

#[test]
fn remove_matches_first_equal_packet_by_current_bytes_not_provenance() {
    check(
        capture([3, 5, 3]),
        r#"
        let items = PacketList(input);
        let key = packet("IP", raw(input[2]));
        let result = items.remove(key);
        let edited = input[2];
        edited.set(0, "ttl", 7);
        items.push(edited);
        items.remove(packet("ipv4", raw(edited)));
        result == () && items.length == 2 && items[0].time_micros == 1 &&
            items[-1].time_micros == 2 && raw(items[-1]) == raw(key) && input.length == 3
        "#,
    );
}

#[test]
fn remove_distinguishes_same_bytes_with_different_protocols() {
    check(
        capture([]),
        r#"
        let udp = packet_hex("UDP", "0800f7f700080000");
        let echo = packet("icmp", raw(udp));
        let items = PacketList([udp, echo, udp]);
        items.remove(echo.copy());
        let missing = false;
        try { items.remove(echo); } catch (e) { missing = e.to_string().contains("not found"); }
        missing && items.length == 2 && items[0].protocol == "udp" && items[1].protocol == "udp"
        "#,
    );
}

#[test]
fn scapy_2_8_slice_vectors() {
    let (engine, mut scope) = offline(capture(0..6));
    engine
        .run_with_scope(&mut scope, "let items = PacketList(input);")
        .unwrap();
    scope.push("lo", rhai::INT::MIN).push("hi", rhai::INT::MAX);
    for (args, expected) in [
        ("(), (), -1", vec![5, 4, 3, 2, 1, 0]),
        ("5, -1, -1", vec![]),
        ("(), (), 2", vec![0, 2, 4]),
        ("4, 0, -2", vec![4, 2]),
        ("-2, (), -2", vec![4, 2, 0]),
        ("-99, 99, 3", vec![0, 3]),
        ("99, -99, -3", vec![5, 2]),
        ("-99, 4, -1", vec![]),
        ("0, (), -1", vec![0]),
        ("(), -2, -1", vec![5]),
        ("3, 3, 1", vec![]),
        ("hi, lo, lo", vec![5]),
        ("2, hi, hi", vec![2]),
        ("lo, -3", vec![0, 1, 2]),
        ("-2, ()", vec![4, 5]),
    ] {
        let slice = engine
            .eval_with_scope::<NativePacketList>(&mut scope, &format!("items.slice({args})"))
            .unwrap();
        let indices: Vec<_> = slice
            .into_iter()
            .map(|p| p.metadata().time_micros)
            .collect();
        assert_eq!(indices, expected, "slice({args})");
    }
}

#[test]
fn filtering_slicing_and_index_removal_preserve_independent_snapshots() {
    check(
        capture([1, 2, 3]),
        r#"
        let items = PacketList(input);
        let p = input[1];
        items.push(p);
        p.set(0, "ttl", 7);
        items.append((IP("192.0.2.1", "198.51.100.2") / TCP(49152, 443)).build());
        let selected = items.filter("UDP").filter(|q| {
            q.set(0, "ttl", 8);
            q.get(1, "dport") >= 9002
        });
        let backwards = selected.slice((), (), -1);
        let copy = backwards.get(0);
        copy.set(0, "ttl", 9);
        let removed = backwards.remove(0);
        let cleared = selected.clear();
        cleared == () && selected.is_empty() && items["TCP"].len() == 1 && items.length == 5 &&
            raw(removed) == raw(input[1]) && raw(items[-2]) == raw(input[1]) &&
            backwards.length == 2 && backwards[0].time_micros == 2 && backwards[-1].time_micros == 1
        "#,
    );
}

#[test]
fn invalid_list_operations_leave_the_source_intact() {
    let (engine, mut scope) = offline(capture([1, 2]));
    engine
        .run_with_scope(&mut scope, "let items = PacketList(input);")
        .unwrap();
    for expr in [
        "items.get(-1)",
        "items.get(2)",
        "items[-3]",
        "items.remove(-1)",
        "items.remove(2)",
        "items.remove(())",
        r#"let other = input[0]; other.set(0, "ttl", 1); items.remove(other)"#,
        "PacketList().remove(input[0])",
        "items.filter(|p| 1)",
        r#"items.filter(|p| { throw "bad filter"; })"#,
        "items.slice(0, 1, 0)",
        "PacketList().slice((), (), 0)",
        "items.slice(false, (), 1)",
        r#"items.slice((), "1", -1)"#,
        "items.slice(0, 1, true)",
    ] {
        assert!(engine.run_with_scope(&mut scope, expr).is_err(), "{expr}");
    }
    let intact =
        "items.len() == 2 && raw(items[0]) == raw(input[0]) && raw(items[-1]) == raw(input[1])";
    assert!(engine.eval_with_scope::<bool>(&mut scope, intact).unwrap());
}

#[test]
fn offline_count_is_bounded_even_for_empty_input() {
    let (engine, mut scope) = offline(capture([]));
    for count in ["-1", "0", "33", "true"] {
        let expr = format!("AsyncSniffer(#{{offline: input, count: {count}}})");
        let err = engine.run_with_scope(&mut scope, &expr).unwrap_err();
        assert!(err.to_string().contains("count"), "{expr}: {err}");
    }
}

#[test]
fn full_capture_and_list_stay_bounded() {
    check(
        capture(0..32),
        r#"
        let s = AsyncSniffer(#{offline: input, count: 32});
        s.start();
        let items = PacketList(s.results).slice((), (), -1);
        let rejected = false;
        try { items.push(input[0]); } catch (e) { rejected = e.to_string().contains("capacity"); }
        let intact = rejected && items.length == 32 && items[0].time_micros == 31;
        items.remove(input[31]);
        items.push(input[0]);
        intact && items.length == 32 && items[0].time_micros == 30 &&
            !s.running && s.count == 32 && s.results.length == 32
        "#,
    );
}

#[test]
fn scapy_2_8_callbacks_observe_count_after_acceptance_before_prn_and_stop() {
    check(
        capture(1..=6),
        r#"
        fn state(s, tag, id) { [tag, id, s.running, s.count, s.results == ()] }
        let view = ();
        let trace = [];
        let s = AsyncSniffer(#{offline: input, count: 3,
            started_callback: || trace.push(state(view, "start", 0)),
            lfilter: |p| {
                let id = p.get(1, "dport") - 9000;
                trace.push(state(view, "filter", id));
                id % 2 == 0
            },
            prn: |p| {
                trace.push(state(view, "prn", p.get(1, "dport") - 9000));
                p.set(0, "ttl", 1);
            },
            stop_filter: |p| {
                let id = p.get(1, "dport") - 9000;
                trace.push(state(view, "stop", id));
                id == 4
            }
        });
        let idle = !s.running && s.count == 0 && s.results == ();
        view = s;
        s.start();
        let detached = view.results;
        view = ();
        detached.replace(0, input[0]);
        idle && trace == [
            ["start",0,true,0,true], ["filter",1,true,0,true], ["filter",2,true,0,true],
            ["prn",2,true,1,true], ["stop",2,true,1,true], ["filter",3,true,1,true],
            ["filter",4,true,1,true], ["prn",4,true,2,true], ["stop",4,true,2,true]
        ] && !s.running && s.count == 2 && s.results.length == 2 &&
            raw(s.results[0]) == raw(input[1]) && raw(s.join(0)[-1]) == raw(input[3])
        "#,
    );
}

#[test]
fn no_storage_still_counts_and_replay_resets_progress() {
    check(
        capture(1..=6),
        r#"
        let view = ();
        let seen = [];
        let s = AsyncSniffer(#{offline: input, count: 2, store: false,
            started_callback: || seen.push([view.count, view.results == ()]),
            lfilter: |p| p.time_micros >= 2,
            stop_filter: |p| { seen.push([view.count, p.time_micros]); false }
        });
        view = s;
        s.start();
        let first = s.count == 2 && s.results.length == 0 && s.stop().length == 0;
        s.start();
        view = ();
        let run = [[0,true], [1,2], [2,3]];
        first && !s.running && s.count == 2 && s.join().length == 0 && seen == run + run
        "#,
    );
}

#[test]
fn empty_and_filtered_out_are_completed_not_pending() {
    check(
        capture([1, 2]),
        r#"
        let s = AsyncSniffer(#{offline: input, lfilter: |p| false, prn: |p| { throw "unexpected"; }});
        s.start();
        let empty = AsyncSniffer(#{offline: s.results});
        empty.start();
        !s.running && s.count == 0 && s.results.length == 0 &&
            !empty.running && empty.count == 0 && empty.join().length == 0 &&
            PacketList(empty.results).slice((), (), -1).is_empty()
        "#,
    );
}

#[test]
fn truncated_records_survive_raw_replay_but_fail_packet_callbacks() {
    let mut input = capture([1]);
    let mut short = input.get(0).unwrap().clone();
    short.microseconds = 1;
    short.data.truncate(2);
    short.captured_length = 2;
    input.push(short.clone()).unwrap();
    let (engine, mut scope) = offline(input);
    let output = engine
        .eval_with_scope::<CaptureCollection>(
            &mut scope,
            "let s = AsyncSniffer(#{offline: input}); s.start(); s.results",
        )
        .unwrap();
    let saved = output.get(1).unwrap();
    assert_eq!(saved.data, short.data);
    assert_eq!(saved.original_length, short.original_length);
    assert_eq!(saved.microseconds, short.microseconds);
    let script = r#"
        let t = AsyncSniffer(#{offline: input, lfilter: |p| true});
        let rejected = false;
        try { t.start(); } catch (e) { rejected = e.to_string().contains("Truncated IPv4"); }
        !s.running && s.count == 2 && rejected && !t.running && t.count == 0 && t.results == ()
    "#;
    assert!(engine.eval_with_scope::<bool>(&mut scope, script).unwrap());
}

#[test]
fn failed_replay_hides_previous_results_and_partial_count() {
    check(
        capture(0..3),
        r#"
        let fail = false;
        let s = AsyncSniffer(#{offline: input, prn: |p| {
            if fail && p.time_micros == 1 { throw "bad packet"; }
        }});
        s.start();
        let first = s.count == 3 && s.results.length == 3;
        fail = true;
        let rejected = false;
        try { s.start(); } catch { rejected = true; }
        let failed = rejected && !s.running && s.status() == "Failed" && s.count == 0 && s.results == ();
        fail = false;
        s.start();
        first && failed && !s.running && s.count == 3 && s.results.length == 3
        "#,
    );
}
