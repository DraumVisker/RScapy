use rscapy_fields::value::FieldValue;
use rscapy_packet::analysis::{
    AnalysisReport, InspectedField, InspectedLayer,
    layout::{pdfdump, psdump},
};
use rscapy_registry::inspection::FieldSpan;

fn report() -> AnalysisReport {
    AnalysisReport {
        captured_length: 14,
        payload_length: 2,
        layers: vec![InspectedLayer {
            protocol: "demo".into(),
            name: "Header".into(),
            description: "PRIVATE layer".into(),
            offset: 8,
            length: 4,
            fields: vec![InspectedField {
                name: "flags".into(),
                value: FieldValue::Bytes(b"PRIVATE payload".to_vec()),
                description: "PRIVATE field".into(),
                span: Some(FieldSpan::new(68, 12).unwrap()),
            }],
        }],
        ..AnalysisReport::default()
    }
}

fn documents(report: &AnalysisReport) -> [String; 2] {
    [psdump, pdfdump].map(|dump| String::from_utf8(dump(report).unwrap()).unwrap())
}

#[test]
fn absolute_locations_and_layer_relative_bars_without_values() {
    let [ps, pdf] = documents(&report());
    assert!(ps.starts_with("%!PS-Adobe-3.0"));
    assert!(pdf.starts_with("%PDF-1.4"));
    assert!(ps.contains("387 649 83 12 rectfill"));
    assert!(pdf.contains("387 649 83 12 re f"));
    for doc in [ps, pdf] {
        for text in [
            "demo",
            "Header",
            "flags",
            "8.4 - 9.7",
            "12 bits",
            "Payload: 2 bytes",
        ] {
            assert!(doc.contains(text));
        }
        assert!(!doc.contains("PRIVATE"));
        assert!(doc.ends_with("%%EOF\n"));
    }
}

#[test]
fn labels_are_bounded_ascii_literals_in_both_formats() {
    let mut r = report();
    let layer = &mut r.layers[0];
    layer.protocol = "p)\\(\n%".into();
    layer.name = "L\r\0é()".into();
    layer.fields[0].name = format!("f)\\(\n{}", "x".repeat(100_000));
    for doc in documents(&r) {
        assert!(doc.is_ascii());
        assert!(doc.contains(r"p\)\\\(?%"));
        assert!(doc.contains(r"L???\(\)"));
        assert!(doc.contains(r"f\)\\\(?xxx"));
        assert!(!doc.contains(&"x".repeat(28)));
        assert!(!doc.contains(['\r', '\0']));
    }
}

#[test]
fn empty_and_unlocated_fields_do_not_invent_coordinates() {
    for doc in documents(&AnalysisReport::default()) {
        assert!(doc.contains("No inspected layers"));
    }
    let mut r = report();
    r.layers[0].fields[0].span = None;
    for doc in documents(&r) {
        assert!(doc.contains("Location unknown"));
        assert!(!doc.contains("8.4"));
    }
}

#[test]
fn pagination_repeats_layer_and_pdf_offsets_are_exact() {
    let mut r = report();
    let fields = &mut r.layers[0].fields;
    fields.resize(43, fields[0].clone());
    let [ps, pdf] = documents(&r);
    assert!(ps.contains("%%Pages: 3\n"));
    assert_eq!(ps.matches("showpage\n").count(), 3);
    assert!(pdf.contains("/Count 3 "));
    for doc in [&ps, &pdf] {
        assert_eq!(doc.matches("Layer 1: demo").count(), 3);
        assert_eq!(doc.matches("(flags)").count(), 43);
    }
    let xref: usize = pdf
        .split("startxref\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(pdf[xref..].starts_with("xref\n0 10\n"));
    for (i, entry) in pdf[xref..].lines().skip(3).take(9).enumerate() {
        let offset: usize = entry[..10].parse().unwrap();
        assert!(pdf[offset..].starts_with(&format!("{} 0 obj\n", i + 1)));
    }
    for stream in pdf.split("/Length ").skip(1) {
        let length: usize = stream.split_whitespace().next().unwrap().parse().unwrap();
        let data = stream.split_once("stream\n").unwrap().1;
        assert!(data[length..].starts_with("endstream"));
    }
}

#[test]
fn page_budget_is_enforced() {
    let mut r = report();
    let field = r.layers[0].fields[0].clone();
    r.layers[0].fields.resize(32 * 21, field.clone());
    for doc in documents(&r) {
        assert!(doc.len() <= 1024 * 1024);
    }
    r.layers[0].fields.push(field);
    assert!(psdump(&r).is_err());
    assert!(pdfdump(&r).is_err());
}

#[test]
fn invalid_or_overflowing_geometry_returns_errors() {
    for dump in [psdump, pdfdump] {
        let mut r = report();
        for (bit_offset, bit_length) in [(63, 1), (64, 0), (95, 2), (68, usize::MAX)] {
            r.layers[0].fields[0].span = Some(FieldSpan {
                bit_offset,
                bit_length,
            });
            assert!(dump(&r).is_err());
        }
        r.layers[0].fields.clear();
        r.layers[0].offset = usize::MAX;
        assert!(dump(&r).is_err());
        r.layers.clear();
        r.captured_length = usize::MAX;
        assert!(dump(&r).is_err());
    }
}

#[test]
fn large_valid_offsets_do_not_expand_the_document() {
    let mut r = report();
    r.captured_length = usize::MAX / 8;
    r.payload_length = 0;
    let layer = &mut r.layers[0];
    layer.offset = 0;
    layer.length = r.captured_length;
    layer.fields[0].span = Some(FieldSpan::new(layer.length * 8 - 1, 1).unwrap());
    for doc in documents(&r) {
        assert!(doc.contains(&format!("{}.7", r.captured_length - 1)));
        assert!(doc.len() < 4096);
    }
}
