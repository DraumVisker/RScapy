use rscapy_io::backend::CaptureBackend;
use rscapy_io::memory::MemoryBackend;
use rscapy_io::transmit::TransmissionBackend;

#[test]
fn byte_exact_transport() {
    let mut backend = MemoryBackend::new(1, 10, 1024);

    let data = [0xff, 0x00, 0xab, 0xcd];

    backend.transmit_frame(&data).unwrap();

    let frame = backend.next_frame().unwrap().unwrap();

    assert_eq!(frame.data, data);
    assert_eq!(frame.original_length, 4);
    assert_eq!(backend.queued_bytes(), 0);
}

#[test]
fn queue_limit() {
    let mut backend = MemoryBackend::new(1, 1, 1024);

    backend.transmit_frame(&[1]).unwrap();

    assert!(backend.transmit_frame(&[2]).is_err());
}

#[test]
fn queue_memory_limit() {
    let mut backend = MemoryBackend::new(1, 10, 2);

    assert!(backend.transmit_frame(&[1, 2, 3]).is_err());
}

#[test]
fn empty_queue() {
    let mut backend = MemoryBackend::new(1, 10, 1024);

    assert!(backend.next_frame().unwrap().is_none());
}
