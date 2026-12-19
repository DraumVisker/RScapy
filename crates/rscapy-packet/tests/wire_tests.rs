use rscapy_core::limits::ResourceLimits;

use rscapy_packet::wire::{FieldPolicy, WirePacket, WirePolicy};

use rscapy_packet::diagnostics::{Diagnostic, Severity, ValidationReport};

#[test]
fn explicit_field_is_preserved() {
    let field = FieldPolicy::Explicit(99u16);

    assert_eq!(field.resolve(|| 20), 99);
}

#[test]
fn automatic_field_is_computed() {
    let field = FieldPolicy::Automatic;

    assert_eq!(field.resolve(|| 20u16), 20);
}

#[test]
fn wire_preserves_arbitrary_bytes() {
    let packet = WirePacket::new(
        vec![255, 0, 255, 0],
        WirePolicy::raw(),
        &ResourceLimits::default(),
    )
    .unwrap();

    assert_eq!(packet.bytes(), &[255, 0, 255, 0]);
}

#[test]
fn wire_replacement() {
    let limits = ResourceLimits::default();

    let mut packet = WirePacket::new(vec![1, 2, 3, 4], WirePolicy::raw(), &limits).unwrap();

    packet.replace(1, 2, &[8, 9], &limits).unwrap();

    assert_eq!(packet.bytes(), &[1, 8, 9, 4]);
}

#[test]
fn invalid_range_preserves_packet() {
    let limits = ResourceLimits::default();

    let mut packet = WirePacket::new(vec![1, 2, 3], WirePolicy::manual(), &limits).unwrap();

    assert!(packet.replace(10, 1, &[7], &limits).is_err());

    assert_eq!(packet.bytes(), &[1, 2, 3]);
}

#[test]
fn diagnostic_policies() {
    let mut report = ValidationReport::default();

    report.push(Diagnostic {
        severity: Severity::Error,
        field: Some("example".into()),
        offset: Some(0),
        message: "Invalid protocol value".into(),
    });

    assert!(!report.allows_encoding(WirePolicy::default().validation));

    assert!(report.allows_encoding(WirePolicy::manual().validation));
}
