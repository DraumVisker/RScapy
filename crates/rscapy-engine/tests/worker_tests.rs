use rscapy_engine::worker::{CancellationToken, Worker};

#[test]
fn background_result() {
    let worker = Worker::spawn(|_| Ok(42u32)).unwrap();

    assert_eq!(worker.wait().unwrap(), 42);
}

#[test]
fn background_error() {
    let worker = Worker::<u32>::spawn(|_| Err("example error".into())).unwrap();

    assert!(worker.wait().is_err());
}

#[test]
fn cancellation_token() {
    let token = CancellationToken::default();

    assert!(!token.is_cancelled());

    token.cancel();

    assert!(token.is_cancelled());
}
