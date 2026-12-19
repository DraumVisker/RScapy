use rscapy_core::limits::ResourceLimits;
use rscapy_core::types::ProtocolId;

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_packet::analysis::{compare::compare, display, inspect};

use rscapy_packet::layer::Layer;
use rscapy_packet::payload::Packet;

use rscapy_registry::discovery::ProtocolRegistry;
use rscapy_registry::inspection::FieldSpan;

fn analyze(packet: &Packet, length: usize) -> rscapy_packet::analysis::AnalysisReport {
    inspect(
        packet,
        length,
        &ProtocolRegistry::new(),
        &ResourceLimits::default(),
    )
    .unwrap()
}

#[test]
fn raw_packet_is_reported() {
    let packet = Packet {
        layers: Vec::new(),
        payload: vec![1, 2, 3],
    };

    let report = analyze(&packet, 3);

    assert_eq!(report.payload_length, 3);

    assert!(
        report
            .findings
            .iter()
            .any(|finding| { finding.code == "UNDECODED_PACKET" })
    );
}

#[test]
fn invalid_layer_boundary_is_reported() {
    let packet = Packet {
        layers: vec![Layer {
            protocol: ProtocolId::new("test").unwrap(),
            fields: Fields::new(),
            offset: 0,
            length: 10,
        }],
        payload: Vec::new(),
    };

    let report = analyze(&packet, 3);

    assert_eq!(report.errors(), 1);
    assert!(!report.is_consistent());
}

#[test]
fn field_values_are_visible() {
    let mut fields = Fields::new();

    fields.insert("value".into(), FieldValue::Unsigned(255));

    let packet = Packet {
        layers: vec![Layer {
            protocol: ProtocolId::new("test").unwrap(),
            fields,
            offset: 0,
            length: 1,
        }],
        payload: Vec::new(),
    };

    let report = analyze(&packet, 1);

    assert!(display::tree(&report).contains("255 (0xff)"));

    assert!(report.field(0, "value").is_some());
}

#[test]
fn field_span_alignment() {
    let span = FieldSpan::new(4, 8).unwrap();

    assert_eq!(span.byte_start(), 0);
    assert_eq!(span.byte_end().unwrap(), 2);

    assert!(span.fits(2));
    assert!(!span.fits(1));
}

#[test]
fn field_span_rejects_overflow() {
    assert!(FieldSpan::new(usize::MAX, 1).is_err());
}

#[test]
fn field_span_rejects_empty_range() {
    assert!(FieldSpan::new(0, 0).is_err());
}

#[test]
fn hex_ascii_display() {
    let output = display::hexdump(&[65, 66, 0, 255], 16);

    assert!(output.contains("41 42 00 ff"));
    assert!(output.contains("AB.."));
}

#[test]
fn hex_display_is_bounded() {
    let output = display::hexdump(&[1, 2, 3, 4], 2);

    assert!(output.contains("2 bytes omitted"));
}

#[test]
fn binary_display() {
    let output = display::bindump(&[0x45], 1);

    assert!(output.contains("01000101"));
}

#[test]
fn identical_packets() {
    let result = compare(&[1, 2, 3], &[1, 2, 3], 100);

    assert!(result.identical());
}

#[test]
fn modified_packet() {
    let result = compare(&[1, 2, 3], &[1, 9, 3, 4], 100);

    assert_eq!(result.total_differences, 2);

    assert_eq!(result.differences[0].offset, 1,);

    assert_eq!(result.differences[1].before, None,);
}

#[test]
fn comparison_limit() {
    let result = compare(&[1, 2, 3], &[4, 5, 6], 1);

    assert_eq!(result.total_differences, 3);
    assert_eq!(result.differences.len(), 1);
    assert_eq!(result.omitted(), 2);
}

#[test]
fn terminal_control_characters_removed() {
    let output = display::safe_text("\u{001b}[31m");

    assert!(!output.contains("\u{001b}"));
}
