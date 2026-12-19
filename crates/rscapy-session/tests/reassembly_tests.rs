use rscapy_session::reassembly::{InsertStatus, ReassemblyBuffer};

#[test]
fn out_of_order_fragments() {
    let mut buffer = ReassemblyBuffer::new(1024, 16);

    buffer.set_total_length(6).unwrap();

    buffer.insert(3, vec![4, 5, 6]).unwrap();
    buffer.insert(0, vec![1, 2, 3]).unwrap();

    assert!(buffer.is_complete());
    assert_eq!(buffer.assemble().unwrap(), vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn duplicate_fragment() {
    let mut buffer = ReassemblyBuffer::new(1024, 16);

    buffer.insert(0, vec![1, 2, 3]).unwrap();

    assert_eq!(
        buffer.insert(0, vec![1, 2, 3]).unwrap(),
        InsertStatus::Duplicate,
    );

    assert_eq!(buffer.stored_bytes(), 3);
}

#[test]
fn overlapping_fragment() {
    let mut buffer = ReassemblyBuffer::new(1024, 16);

    buffer.insert(0, vec![1, 2, 3]).unwrap();

    assert!(buffer.insert(2, vec![4, 5]).is_err());
}

#[test]
fn incomplete_fragments() {
    let mut buffer = ReassemblyBuffer::new(1024, 16);

    buffer.set_total_length(10).unwrap();
    buffer.insert(0, vec![1, 2, 3]).unwrap();

    assert!(!buffer.is_complete());
    assert!(buffer.assemble().is_err());
}

#[test]
fn memory_limit() {
    let mut buffer = ReassemblyBuffer::new(4, 16);

    assert!(buffer.insert(0, vec![0; 5]).is_err());
}
