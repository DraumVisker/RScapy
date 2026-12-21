//! cargo run --offline --release -p rscapy-pcap --example metrics_bench
use rscapy_pcap::{metrics::Metrics, reader::CaptureRecord};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn main() {
    const PACKETS: u64 = 10_000_000;
    const SNAPSHOTS: u64 = 10_000;
    let records = [64, 100, 200, 400, 800, 1500, 9000, 9100].map(|len| CaptureRecord {
        seconds: 0,
        microseconds: 0,
        original_length: len,
        captured_length: len,
        link_type: 1,
        data: vec![0; len as usize],
    });
    let mut metrics = Metrics::default();
    let start = Instant::now();
    for i in 0..PACKETS {
        let record = &records[i as usize % records.len()];
        metrics.observe(Duration::from_micros(i * 100), black_box(record));
    }
    let elapsed = start.elapsed().as_secs_f64();
    let end = Duration::from_micros((PACKETS - 1) * 100);
    let snapshot = metrics.snapshot(end);
    assert_eq!(snapshot.packets, PACKETS);
    assert_eq!(snapshot.histogram, [PACKETS / 8; 8]);
    assert_eq!(snapshot.window(300).packets, 3_000_000);
    println!(
        "{PACKETS} observations: {:.2} ns/packet, {:.2} Mpackets/s",
        elapsed * 1e9 / PACKETS as f64,
        PACKETS as f64 / elapsed / 1e6
    );

    let start = Instant::now();
    for _ in 0..SNAPSHOTS {
        black_box(black_box(&metrics).snapshot(end));
    }
    println!(
        "{SNAPSHOTS} full snapshots: {:.2} us/snapshot",
        start.elapsed().as_secs_f64() * 1e6 / SNAPSHOTS as f64
    );
}
