use rscapy_fields::accounting::{
    FieldBudget, FieldUsage, MeasurementError, measure, measure_checked,
};
use rscapy_fields::value::{FieldValue, Fields};

#[test]
fn nested_counts_and_legacy_messages() {
    let nested = Fields::from([("id".into(), FieldValue::Text("é".into()))]);
    let fields = Fields::from([(
        "x".into(),
        FieldValue::Sequence(vec![FieldValue::Structure(nested)]),
    )]);
    let exact = FieldBudget {
        max_nodes: 3,
        max_bytes: 5,
        max_depth: 3,
    };
    let usage = FieldUsage {
        nodes: 3,
        bytes: 5,
        depth: 3,
    };
    assert_eq!(measure_checked(&fields, exact), Ok(usage));
    assert_eq!(measure(&fields, exact), Ok(usage));

    for (budget, error, message) in [
        (
            FieldBudget {
                max_nodes: 2,
                ..exact
            },
            MeasurementError::Nodes {
                limit: 2,
                actual: 3,
            },
            "Field resource budget exceeded",
        ),
        (
            FieldBudget {
                max_bytes: 1,
                ..exact
            },
            MeasurementError::Bytes {
                limit: 1,
                actual: 3,
            },
            "Field resource budget exceeded",
        ),
        (
            FieldBudget {
                max_bytes: 4,
                ..exact
            },
            MeasurementError::Bytes {
                limit: 4,
                actual: 5,
            },
            "Field resource budget exceeded",
        ),
        (
            FieldBudget {
                max_depth: 2,
                ..exact
            },
            MeasurementError::Depth {
                limit: 2,
                actual: 3,
            },
            "Field nesting limit exceeded",
        ),
    ] {
        assert_eq!(measure_checked(&fields, budget), Err(error));
        assert_eq!(measure(&fields, budget).unwrap_err(), message);
    }
}
