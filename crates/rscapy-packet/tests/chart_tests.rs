use rscapy_fields::value::FieldValue;
use rscapy_packet::{analysis::charts::Chart, payload::Packet};

fn ip(ttl: u8) -> Packet {
    let mut bytes = [0; 28];
    bytes[0] = 0x45;
    bytes[3] = 28;
    bytes[8] = ttl;
    bytes[9] = 17;
    bytes[21] = 53;
    bytes[25] = 8;
    Packet::from_bytes("ipv4", &bytes).unwrap()
}

#[test]
fn capture_shape_and_empty_input() {
    assert!(Chart::new(&[], &[1], &[]).is_err());
    assert!(Chart::new(&[], &[], &[1]).is_err());
    assert!(Chart::new(&vec![Packet::default(); 33], &[1; 33], &[0; 33]).is_err());
    assert!(Chart::new(&vec![Packet::default(); 32], &[1; 32], &[0; 32]).is_ok());
    let empty = Chart::new(&[], &[], &[]).unwrap();
    assert!(empty.plot("length", "svg").unwrap().contains("No samples"));
    assert!(empty.protocols("text").unwrap().contains("No observations"));
    assert!(empty.bandwidth(1, "text").unwrap().contains("0 samples"));
}

#[test]
fn aliases_and_metadata_are_distinct() {
    let packets = [ip(64), ip(55)];
    let chart = Chart::new(&packets, &[42, 46], &[0, 1]).unwrap();
    for (field, expected) in [
        ("length", "42 46"),
        ("len", "42 46"),
        ("IP.len", "28 28"),
        ("IP.proto", "17 17"),
        ("udp.sport", "53 53"),
        ("ttl", "64 55"),
    ] {
        assert_eq!(
            chart.plot(field, "text").unwrap().lines().last(),
            Some(expected)
        );
    }
    let multi = chart.multiplot(&["length", "ipv4.ttl"], "text").unwrap();
    assert!(multi.contains("▁█\n42 46") && multi.contains("█▁\n64 55"));
    assert!(chart.multiplot(&[], "text").is_err());
    assert!(chart.multiplot(&["ttl"; 9], "svg").is_err());
}

#[test]
fn gaps_break_lines_and_first_differences() {
    let packets = [ip(64), ip(60), Packet::default(), ip(9), ip(12)];
    let chart = Chart::new(&packets, &[1; 5], &[0; 5]).unwrap();
    let text = chart.plot("IP.ttl", "text").unwrap();
    assert!(text.contains("1 missing") && text.ends_with("64 60 NA 9 12\n"));
    assert!(
        chart
            .diffplot("IP.ttl", "text")
            .unwrap()
            .ends_with("NA -4 NA NA 3\n")
    );
    let svg = chart.plot("IP.ttl", "svg").unwrap();
    assert_eq!(svg.matches("<line ").count(), 2);
    assert!(svg.contains("2: missing"));
    assert!(chart.plot("tcp.dport", "svg").is_err());
}

#[test]
fn rejected_labels_formats_and_values() {
    let mut packet = ip(10);
    let fields = &mut packet.layers[0].fields;
    fields.insert("bad".into(), FieldValue::Float(f64::NAN));
    fields.insert("label".into(), FieldValue::Text("<script>".into()));
    fields.insert("_private".into(), FieldValue::Unsigned(1));
    let packets = [packet];
    let chart = Chart::new(&packets, &[1], &[1]).unwrap();
    for field in [
        "IP.bad",
        "IP.label",
        "IP._private",
        "_private",
        "<script>",
        "ttl\n",
        "",
    ] {
        assert!(chart.plot(field, "svg").is_err());
    }
    assert!(chart.plot("length", "png").is_err());
    assert!(chart.histogram(1, "html").is_err());
}

#[test]
fn repeated_headers_count_once_and_raw_is_visible() {
    let mut packet = ip(10);
    packet.layers.push(packet.layers[0].clone());
    packet.payload.push(1);
    let packets = [packet, ip(20)];
    let text = Chart::new(&packets, &[1; 2], &[0; 2])
        .unwrap()
        .protocols("text")
        .unwrap();
    let rows: Vec<_> = text
        .lines()
        .skip(1)
        .map(|row| row.split_whitespace().take(2).collect::<Vec<_>>())
        .collect();
    assert_eq!(rows, [["ipv4", "2"], ["udp", "2"], ["raw", "1"]]);
}

#[test]
fn inclusive_histogram_bins_retain_empty_ranges_and_bound_allocations() {
    let packets = vec![Packet::default(); 4];
    let chart = Chart::new(&packets, &[0, 9, 10, 30], &[0; 4]).unwrap();
    let svg = chart.histogram(10, "svg").unwrap();
    for bin in ["0-9: 2", "10-19: 1", "20-29: 0", "30-39: 1"] {
        assert!(svg.contains(bin));
    }
    assert!(chart.histogram(0, "svg").is_err());
    let extreme = Chart::new(&packets, &[63, 64, 0, usize::MAX], &[0; 4]).unwrap();
    assert!(extreme.histogram(1, "text").is_err());
    assert!(
        extreme
            .histogram(usize::MAX, "text")
            .unwrap()
            .contains(&format!("{0}-{0}", usize::MAX))
    );
}

#[test]
fn rates_use_full_intervals_including_gaps_and_last_bin() {
    let packets = vec![Packet::default(); 4];
    let chart = Chart::new(&packets, &[10, 20, 40, 50], &[-1, 499998, 499999, 1499999]).unwrap();
    let text = chart.bandwidth(500, "text").unwrap();
    assert!(text.contains("bytes/s") && text.contains("\n60 80 0 100\n"));
    assert!(text.contains("packets/s") && text.ends_with("4 2 0 2\n"));
    assert!(chart.bandwidth(0, "text").is_err());
    assert!(chart.bandwidth(u64::MAX, "text").is_err());
}

#[test]
fn timestamps_never_wrap_or_create_unbounded_bins() {
    let packets = [Packet::default(), Packet::default()];
    for times in [[1, 0], [i64::MIN, i64::MAX], [0, 64000]] {
        let chart = Chart::new(&packets, &[1; 2], &times).unwrap();
        assert!(chart.bandwidth(1, "text").is_err());
    }
    let chart = Chart::new(&packets, &[1; 2], &[0, 63999]).unwrap();
    assert!(chart.bandwidth(1, "svg").unwrap().contains("64 samples"));
    let chart = Chart::new(&packets, &[usize::MAX; 2], &[1, 1]).unwrap();
    assert!(chart.bandwidth(2000, "text").unwrap().ends_with("\n1\n"));
}

#[test]
fn all_charts_render_as_standalone_dark_svg() {
    let packets = [ip(64), ip(64)];
    let chart = Chart::new(&packets, &[1; 2], &[0; 2]).unwrap();
    for result in [
        chart.plot("length", "svg"),
        chart.diffplot("ttl", "svg"),
        chart.multiplot(&["length", "ttl"], "svg"),
        chart.protocols("svg"),
        chart.histogram(1, "svg"),
        chart.bandwidth(1, "svg"),
    ] {
        let svg = result.unwrap();
        assert!(
            svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"") && svg.ends_with("</svg>")
        );
        assert!(svg.contains("#282a36") && svg.contains("#8be9fd"));
        assert!(!svg.contains("NaN") && !svg.contains("<script"));
    }
}
