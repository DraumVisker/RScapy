use rscapy_packet::analysis::dissection::{Dissection, DissectionField, MAX_EXPORT_BYTES};

#[test]
fn shared_byte_bit_fields_map_to_the_same_byte() {
    let a = DissectionField {
        layer: "ipv4".into(),
        name: "version".into(),
        bit_offset: Some(0),
        bit_length: Some(4),
        color: 0,
    };

    let b = DissectionField {
        name: "ihl".into(),
        bit_offset: Some(4),
        ..a.clone()
    };

    assert_eq!(a.byte_range(), Some(0..1));
    assert_eq!(b.byte_range(), Some(0..1));

    assert!(a.contains_byte(0));
    assert!(b.contains_byte(0));

    assert!(!a.contains_byte(1));
}

#[test]
fn unknown_location_has_no_invented_span() {
    let field = DissectionField {
        layer: "unknown".into(),
        name: "unknown".into(),
        bit_offset: None,
        bit_length: None,
        color: 0,
    };

    assert_eq!(field.byte_range(), None);
    assert!(!field.contains_byte(0));
}

#[test]
fn crossing_byte_boundary_uses_inclusive_byte_coverage() {
    let field = DissectionField {
        layer: "example".into(),
        name: "crossing".into(),
        bit_offset: Some(6),
        bit_length: Some(5),
        color: 0,
    };

    assert_eq!(field.byte_range(), Some(0..2));
}

#[test]
fn malformed_packet_preserves_every_byte() {
    let raw = vec![0xff, 0x01, 0x02, 0x03];

    let diagram = Dissection::inspect("invalid_protocol", &raw);

    assert_eq!(diagram.bytes, raw);
    assert!(diagram.warning.is_some());

    let svg = diagram.svg().unwrap();

    assert!(svg.contains(">ff</text>"));
    assert!(svg.contains(">01</text>"));
    assert!(svg.contains(">02</text>"));
    assert!(svg.contains(">03</text>"));
}

#[test]
fn svg_contains_real_connector_paths() {
    let mut diagram = Dissection::raw(&[0x45], "example".into());

    diagram.fields.push(DissectionField {
        layer: "ipv4".into(),
        name: "version".into(),
        bit_offset: Some(0),
        bit_length: Some(4),
        color: 0,
    });

    let svg = diagram.svg().unwrap();

    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("<path"));
    assert!(svg.contains("ipv4.version"));
    assert!(svg.contains(">45</text>"));
    assert!(svg.contains("#bd93f9"));
}

#[test]
fn markup_is_escaped() {
    let diagram = Dissection::raw(&[1], "<script>bad</script>".into());

    let svg = diagram.svg().unwrap();

    assert!(!svg.contains("<script>"));
    assert!(svg.contains("&lt;script&gt;"));
}

#[test]
fn oversized_export_is_rejected_without_losing_data() {
    let bytes = vec![0; MAX_EXPORT_BYTES + 1];

    let diagram = Dissection::raw(&bytes, "large packet".into());

    assert!(diagram.svg().is_err());
    assert_eq!(diagram.bytes, bytes);
}

#[test]
fn png_has_valid_signature() {
    let diagram = Dissection::raw(&[0x45, 0x00], "test".into());

    let png = diagram.png().unwrap();

    assert!(png.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]));
    let image = resvg::tiny_skia::Pixmap::decode_png(&png).unwrap();
    assert_eq!((image.width(), image.height()), (1120, 216));
    assert!(image.pixels().iter().all(|pixel| pixel.alpha() == 255));
}

#[test]
fn long_field_labels_remain_distinguishable_in_the_fixed_column() {
    let mut diagram = Dissection::raw(&[0xab], "fixture".into());
    for suffix in ["source", "target"] {
        diagram.fields.push(DissectionField {
            layer: "extension".into(),
            name: format!("a_very_long_extension_field_{suffix}"),
            bit_offset: Some(0),
            bit_length: Some(8),
            color: 0,
        });
    }
    let svg = diagram.svg().unwrap();
    for suffix in ["source", "target"] {
        assert!(svg.contains(&format!("…{suffix}</text>")));
    }
    resvg::tiny_skia::Pixmap::decode_png(&diagram.png().unwrap()).unwrap();
}

#[test]
fn png_renders_warning_labels_when_system_fonts_are_available() {
    use resvg::usvg::fontdb::{Database, Family, Query};

    let mut fonts = Database::new();
    fonts.load_system_fonts();
    // Headless hosts may have neither the requested font nor usvg's fallback.
    let query = Query {
        families: &[Family::Monospace, Family::Serif],
        ..Query::default()
    };
    if fonts.query(&query).is_none() {
        return;
    }

    let render = |label: &str| Dissection::raw(&[0x45, 0x00], label.into()).png().unwrap();
    assert_ne!(render("AAAA"), render("BBBB"), "warning text was lost");
}

#[test]
fn empty_packet_can_be_rendered_as_raw() {
    let diagram = Dissection::raw(&[], "empty".into());

    assert!(diagram.svg().is_ok());
}

#[test]
fn direct_diagrams_enforce_field_and_span_limits_before_export() {
    use rscapy_packet::analysis::dissection::MAX_FIELDS;
    let mut diagram = Dissection::raw(&[0x45], String::new());
    let mut field = DissectionField {
        layer: "example".into(),
        name: "value".into(),
        bit_offset: None,
        bit_length: None,
        color: 0,
    };
    diagram.fields = vec![field.clone(); MAX_FIELDS + 1];
    assert!(diagram.svg().is_err());
    diagram.fields.truncate(MAX_FIELDS);
    assert!(diagram.svg().is_ok());
    for (start, width) in [
        (Some(0), None),
        (None, Some(1)),
        (Some(0), Some(0)),
        (Some(7), Some(2)),
        (Some(1), Some(usize::MAX)),
        (Some(0), Some(usize::MAX)),
    ] {
        field.bit_offset = start;
        field.bit_length = width;
        diagram.fields = vec![field.clone()];
        assert!(diagram.svg().is_err());
        assert!(diagram.png().is_err());
    }
}

#[test]
fn repeated_layers_keep_sources_after_span_sort_and_truncation() {
    use rscapy_fields::value::FieldValue;
    use rscapy_packet::analysis::{AnalysisReport, InspectedField, InspectedLayer};
    use rscapy_registry::inspection::FieldSpan;
    let layer = |offset: usize| InspectedLayer {
        protocol: "repeat".into(),
        name: "demo".into(),
        description: String::new(),
        offset,
        length: 1,
        fields: vec![InspectedField {
            name: "value".into(),
            value: FieldValue::Unsigned(offset as u128),
            description: String::new(),
            span: Some(FieldSpan::new(offset * 8, 8).unwrap()),
        }],
    };
    let report = AnalysisReport {
        captured_length: 1,
        layers: vec![layer(1), layer(0)],
        ..Default::default()
    };
    let (data, sources) = Dissection::from_report_with_sources(&[0, 1], &report);
    assert_eq!(sources, [(1, 0), (0, 0)]);
    assert_eq!(data.fields[0].byte_range(), Some(0..1));
    assert_eq!(data.fields[1].byte_range(), None);
    assert_eq!(data.bytes, [0, 1]);
}

#[test]
fn shared_bits_have_separate_rows_and_an_intact_ascii_dump() {
    let mut diagram = Dissection::raw(b"E<&", "fixture".into());
    for offset in [0, 4] {
        diagram.fields.push(DissectionField {
            layer: "ipv4".into(),
            name: "part".into(),
            bit_offset: Some(offset),
            bit_length: Some(4),
            color: 0,
        });
    }
    let svg = diagram.svg().unwrap();
    for label in ["0.0 +4b", "0.4 +4b", "ASCII", "E", "&lt;", "&amp;"] {
        assert!(svg.contains(&format!(">{label}</text>")));
    }
    assert_eq!(svg.matches(">0..0</text>").count(), 2);
    assert!(svg.contains("M 530 119 h 50"));
    assert!(svg.contains("M 530 144 h 50"));
}
