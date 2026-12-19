use rscapy_fields::accounting::{FieldBudget, measure};

use rscapy_fields::schema::{FieldConstraint, FieldSpec};

use rscapy_fields::value::{FieldValue, Fields};

fn integer_spec() -> FieldSpec {
    FieldSpec {
        name: "value".into(),
        constraint: FieldConstraint::Unsigned { bits: 8 },
        required: true,
        allow_auto: true,
    }
}

#[test]
fn valid_integer() {
    assert!(
        integer_spec()
            .validate(Some(&FieldValue::Unsigned(255)))
            .is_ok()
    );
}

#[test]
fn invalid_integer_width() {
    assert!(
        integer_spec()
            .validate(Some(&FieldValue::Unsigned(256)))
            .is_err()
    );
}

#[test]
fn automatic_value() {
    assert!(integer_spec().validate(Some(&FieldValue::Auto)).is_ok());
}

#[test]
fn missing_required_value() {
    assert!(integer_spec().validate(None).is_err());
}

#[test]
fn recursive_fields_are_counted() {
    let mut fields = Fields::new();

    fields.insert(
        "items".into(),
        FieldValue::Sequence(vec![FieldValue::Unsigned(1), FieldValue::Unsigned(2)]),
    );

    let usage = measure(&fields, FieldBudget::default()).unwrap();

    assert_eq!(usage.nodes, 3);
    assert_eq!(usage.depth, 2);
}

#[test]
fn recursive_depth_limit() {
    let mut fields = Fields::new();

    fields.insert(
        "items".into(),
        FieldValue::Sequence(vec![FieldValue::Unsigned(1)]),
    );

    let budget = FieldBudget {
        max_depth: 1,
        ..FieldBudget::default()
    };

    assert!(measure(&fields, budget).is_err());
}

#[test]
fn field_byte_budget() {
    let mut fields = Fields::new();

    fields.insert("bytes".into(), FieldValue::Bytes(vec![0; 128]));

    let budget = FieldBudget {
        max_bytes: 64,
        ..FieldBudget::default()
    };

    assert!(measure(&fields, budget).is_err());
}
