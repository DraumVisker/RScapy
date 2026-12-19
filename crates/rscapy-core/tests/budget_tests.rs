use rscapy_core::budget::Budget;
use rscapy_core::testdata::{TestData, truncations};

#[test]
fn budget_reservation() {
    let mut budget = Budget::new(100);

    budget.reserve(40).unwrap();

    assert_eq!(budget.used(), 40);
    assert_eq!(budget.remaining(), 60);
}

#[test]
fn budget_rejects_overflow() {
    let mut budget = Budget::new(10);

    budget.reserve(5).unwrap();

    assert!(budget.reserve(6).is_err());
    assert_eq!(budget.used(), 5);
}

#[test]
fn budget_release() {
    let mut budget = Budget::new(10);

    budget.reserve(8).unwrap();
    budget.release(3).unwrap();

    assert_eq!(budget.used(), 5);
}

#[test]
fn budget_invalid_release() {
    let mut budget = Budget::new(10);

    assert!(budget.release(1).is_err());
}

#[test]
fn deterministic_testdata() {
    let mut first = TestData::new(42);
    let mut second = TestData::new(42);

    assert_eq!(first.bytes(128).unwrap(), second.bytes(128).unwrap(),);
}

#[test]
fn truncation_cases() {
    let data = [1, 2, 3];

    let lengths: Vec<_> = truncations(&data).map(<[u8]>::len).collect();

    assert_eq!(lengths, vec![0, 1, 2, 3]);
}
