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

fn radio(rate: u8, signal: i8) -> Packet {
    // RadioTap rate and antenna signal followed by an 802.11 ACK.
    let mut bytes = vec![0, 0, 10, 0, 0x24, 0, 0, 0, rate, signal as u8];
    bytes.extend([0xd4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    Packet::from_bytes("radiotap", &bytes).unwrap()
}

#[test]
fn radiotap_selectors_preserve_raw_units_and_gaps_in_all_plot_modes() {
    let packets = [radio(12, -40), radio(18, -43), ip(1), radio(24, -31)];
    let chart = Chart::new(&packets, &[20, 20, 28, 20], &[0; 4]).unwrap();
    for field in [
        "radiotap.dBm_AntSignal",
        "RadioTap.DBM_antsignal",
        "dbm_antsignal",
    ] {
        let plot = chart.plot(field, "text").unwrap();
        let diff = chart.diffplot(field, "text").unwrap();
        assert_eq!(plot.lines().last(), Some("-40 -43 NA -31"));
        assert_eq!(diff.lines().last(), Some("NA -3 NA NA"));
    }
    for field in ["radiotap.Rate", "RADIOTAP.rate", "Rate", "rAtE"] {
        let plot = chart.plot(field, "text").unwrap();
        let diff = chart.diffplot(field, "text").unwrap();
        assert_eq!(plot.lines().last(), Some("12 18 NA 24"));
        assert_eq!(diff.lines().last(), Some("NA 6 NA NA"));
    }
    let svg = chart
        .multiplot(&["radiotap.rATE", "dBm_AntSignal"], "svg")
        .unwrap();
    assert!(svg.contains("radiotap.rATE · 3 samples · 1 missing"));
    assert!(svg.contains("<title>0: 12</title>") && svg.contains("<title>0: -40</title>"));
    assert_eq!(svg.matches("<line ").count(), 2);
    assert!(
        chart
            .plot("RadioTap.LEN", "text")
            .unwrap()
            .ends_with("10 10 NA 10\n")
    );
}

#[test]
fn exact_keys_beat_case_variants_and_aliases() {
    let mut packet = ip(10);
    let fields = &mut packet.layers[0].fields;
    fields.insert("Proto".into(), FieldValue::Unsigned(90));
    fields.insert("proto".into(), FieldValue::Unsigned(91));
    let mut folded = ip(20);
    folded.layers[0]
        .fields
        .insert("Proto".into(), FieldValue::Unsigned(92));
    let packets = [packet, folded, ip(30)];
    let chart = Chart::new(&packets, &[28; 3], &[0; 3]).unwrap();
    for (field, values) in [
        ("IP.Proto", "90 92 17"),
        ("Proto", "90 92 17"),
        ("Ip.proto", "91 92 17"),
        ("proto", "91 92 17"),
    ] {
        assert_eq!(
            chart.plot(field, "text").unwrap().lines().last(),
            Some(values)
        );
    }
}

#[test]
fn qualified_lookup_stops_at_first_header_bare_lookup_checks_all_keys_before_aliases() {
    let mut packet = ip(10);
    let mut inner = packet.layers[0].clone();
    inner
        .fields
        .insert("Proto".into(), FieldValue::Unsigned(91));
    packet.layers.push(inner);
    let mut missing = packet.clone();
    missing.layers[0].fields.remove("protocol");
    let mut automatic = packet.clone();
    automatic.layers[0]
        .fields
        .insert("PROTO".into(), FieldValue::Auto);
    let packets = [packet, missing, automatic, ip(20)];
    let chart = Chart::new(&packets, &[28; 4], &[0; 4]).unwrap();
    let plot = chart
        .multiplot(&["iP.pRoTo", "pRoTo", "Proto"], "text")
        .unwrap();
    let rows: Vec<_> = plot.lines().skip(2).step_by(2).collect();
    assert_eq!(rows, ["17 NA NA 17", "91 91 NA 17", "91 91 91 17"]);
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

fn ticks(svg: &str) -> Vec<&str> {
    svg.lines()
        .filter(|line| line.contains("text-anchor=\"end\""))
        .map(|line| {
            let (_, text) = line.split_once("<text x=\"").unwrap();
            let (x, rest) = text.split_once('"').unwrap();
            let label = rest.split_once('>').unwrap().1.split_once('<').unwrap().0;
            // Allow eight pixels per 13px monospace glyph inside the panel.
            assert!(
                x.parse::<usize>().unwrap() >= 32 + 8 * label.len(),
                "{line}"
            );
            label
        })
        .collect()
}

fn sample(value: FieldValue) -> Packet {
    let mut packet = ip(1);
    packet.layers[0].fields.insert("n".into(), value);
    packet
}

#[test]
fn nearby_tcp_sequence_ticks_remain_distinct() {
    let packets = [1_000_000_000u32, 1_000_000_002].map(|seq| {
        let mut bytes = [0; 20];
        bytes[4..8].copy_from_slice(&seq.to_be_bytes());
        bytes[12] = 0x50;
        Packet::from_bytes("tcp", &bytes).unwrap()
    });
    let chart = Chart::new(&packets, &[20; 2], &[0; 2]).unwrap();
    assert!(
        chart
            .plot("tcp.seq", "text")
            .unwrap()
            .ends_with("1000000000 1000000002\n")
    );
    let svg = chart.plot("tcp.seq", "svg").unwrap();
    assert_eq!(ticks(&svg), ["1000000002", "1000000001", "1000000000"]);
}

#[test]
fn negative_and_constant_ticks_fit_the_panel() {
    let packets =
        [-1_000_000_000_000_002, -1_000_000_000_000_000].map(|n| sample(FieldValue::Signed(n)));
    let chart = Chart::new(&packets, &[28; 2], &[0; 2]).unwrap();
    let svg = chart.plot("n", "svg").unwrap();
    assert_eq!(
        ticks(&svg),
        [
            "-1000000000000000",
            "-1000000000000001",
            "-1000000000000002"
        ]
    );
    let crossing = [
        sample(FieldValue::Signed(-2)),
        sample(FieldValue::Unsigned(1)),
    ];
    let chart = Chart::new(&crossing, &[28; 2], &[0; 2]).unwrap();
    assert_eq!(ticks(&chart.plot("n", "svg").unwrap()), ["1", "-0.5", "-2"]);

    let constant = [sample(FieldValue::Signed(i128::MIN))];
    let svg = Chart::new(&constant, &[28], &[0])
        .unwrap()
        .plot("n", "svg")
        .unwrap();
    assert_eq!(ticks(&svg), [i128::MIN.to_string()]);
    assert!(svg.contains("cy=\"108.00\""));
}

#[test]
fn adjacent_wide_integers_keep_exact_samples_differences_and_geometry() {
    let hi = u128::MAX;
    let packets = [hi - 2, hi - 1, hi].map(|n| sample(FieldValue::Unsigned(n)));
    let chart = Chart::new(&packets, &[28; 3], &[0; 3]).unwrap();
    let text = chart.plot("n", "text").unwrap();
    assert!(text.ends_with(&format!("▁▅█\n{} {} {hi}\n", hi - 2, hi - 1)));
    assert!(chart.diffplot("n", "text").unwrap().ends_with("NA 1 1\n"));
    let svg = chart.plot("n", "svg").unwrap();
    assert_eq!(
        ticks(&svg),
        [hi.to_string(), (hi - 1).to_string(), (hi - 2).to_string()]
    );
    assert!(svg.contains(&format!("<title>2: {hi}</title>")));
    for y in ["164.00", "108.00", "52.00"] {
        assert!(svg.contains(&format!("cy=\"{y}\"")));
    }

    let descending = [
        sample(FieldValue::Unsigned(hi)),
        sample(FieldValue::Signed(0)),
    ];
    let chart = Chart::new(&descending, &[28; 2], &[0; 2]).unwrap();
    assert_eq!(
        ticks(&chart.diffplot("n", "svg").unwrap()),
        [format!("-{hi}")]
    );
    let overflow = [
        sample(FieldValue::Unsigned(hi)),
        sample(FieldValue::Signed(-1)),
    ];
    let chart = Chart::new(&overflow, &[28; 2], &[0; 2]).unwrap();
    assert_eq!(
        chart.diffplot("n", "text").unwrap_err(),
        "Difference overflow"
    );
}

#[test]
fn mixed_numeric_samples_use_the_same_precision_for_bounds_and_offsets() {
    // At 2^56 the float spacing is 16. Rounding the last sample first hides its seven-unit lead.
    let base = 1u128 << 56;
    let packets = [
        sample(FieldValue::Unsigned(base)),
        sample(FieldValue::Float((base + 16) as f64)),
        sample(FieldValue::Unsigned(base + 23)),
    ];
    let chart = Chart::new(&packets, &[28; 3], &[0; 3]).unwrap();
    assert!(chart.plot("n", "text").unwrap().contains("▁▆█"));
    assert!(chart.diffplot("n", "text").unwrap().ends_with("NA 16 7\n"));

    for (integer, float, difference) in [
        (
            FieldValue::Signed(-(base as i128 + 9)),
            -(base as f64),
            "NA 9",
        ),
        (FieldValue::Unsigned(u128::MAX), u128::MAX as f64, "NA 1"),
    ] {
        let packets = [sample(integer), sample(FieldValue::Float(float))];
        let chart = Chart::new(&packets, &[28; 2], &[0; 2]).unwrap();
        let text = chart.diffplot("n", "text").unwrap();
        assert_eq!(text.lines().last(), Some(difference));
    }
}

#[test]
fn mixed_counter_labels_keep_the_same_order_as_the_points() {
    let base = 1u128 << 64;
    let low = base as f64;
    let high = base + 1;
    let packets = [
        sample(FieldValue::Float(low)),
        sample(FieldValue::Unsigned(high)),
    ];
    let chart = Chart::new(&packets, &[28; 2], &[0; 2]).unwrap();
    assert!(
        chart
            .plot("n", "text")
            .unwrap()
            .ends_with(&format!("{base} {high}\n"))
    );
    let svg = chart.plot("n", "svg").unwrap();
    assert!(svg.contains(&format!("<title>0: {base}</title>")));
    assert_eq!(
        ticks(&svg),
        [high.to_string(), format!("{base}.5"), base.to_string()]
    );

    let crossing = [
        sample(FieldValue::Float(-low)),
        sample(FieldValue::Unsigned(high)),
    ];
    let chart = Chart::new(&crossing, &[28; 2], &[0; 2]).unwrap();
    let svg = chart.plot("n", "svg").unwrap();
    assert_eq!(
        ticks(&svg),
        [high.to_string(), "0.5".into(), format!("-{base}")]
    );

    let beyond = -(u128::MAX as f64);
    let packets = [
        sample(FieldValue::Float(beyond)),
        sample(FieldValue::Unsigned(u128::MAX)),
    ];
    let chart = Chart::new(&packets, &[28; 2], &[0; 2]).unwrap();
    let svg = chart.plot("n", "svg").unwrap();
    assert_eq!(
        ticks(&svg),
        [u128::MAX.to_string(), "-0.5".into(), format!("{beyond:.0}")]
    );
}

#[test]
fn floating_ticks_do_not_round_together_or_repeat_an_endpoint() {
    for (lo, hi) in [(0.12345671, 0.12345673), (f64::MAX.next_down(), f64::MAX)] {
        let packets = [lo, hi].map(|n| sample(FieldValue::Float(n)));
        let svg = Chart::new(&packets, &[28; 2], &[0; 2])
            .unwrap()
            .plot("n", "svg")
            .unwrap();
        let values: Vec<f64> = ticks(&svg).iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(values.first(), Some(&hi));
        assert_eq!(values.last(), Some(&lo));
        assert!(values.windows(2).all(|pair| pair[0] > pair[1]));
    }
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
