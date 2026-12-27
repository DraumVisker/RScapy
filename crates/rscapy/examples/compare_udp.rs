//! Offline comparison fixture. See docs/development/BENCHMARKS.md for the Scapy run.
use rscapy::prelude::{LayerSpec, LayerStack};
use std::{hint::black_box, time::Instant};

const EXPECTED: &str =
    "45000028000000004011f6c1c0000201c0000202303900350014f96c48656c6c6f20536361707921";

fn build() -> Result<Vec<u8>, String> {
    let ip = LayerStack::new(LayerSpec::Ipv4 {
        source: "192.0.2.1".parse().unwrap(),
        destination: "192.0.2.2".parse().unwrap(),
    })?;
    let udp = LayerStack::new(LayerSpec::Udp {
        source: 12345,
        destination: 53,
    })?;
    let data = LayerStack::new(LayerSpec::Raw(b"Hello Scapy!".to_vec()))?;
    Ok(ip.compose(&udp)?.compose(&data)?.build()?.bytes)
}

fn measure(label: &str, mut operation: impl FnMut() -> Vec<u8>) {
    let expected = rscapy::packet::standard::workbench::parse_hex(EXPECTED).unwrap();
    assert_eq!(operation(), expected);
    for _ in 0..100 {
        black_box(operation());
    }
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..10_000 {
            black_box(operation());
        }
        *sample = start.elapsed().as_secs_f64() * 1e6 / 10_000.0;
    }
    samples.sort_by(f64::total_cmp);
    println!("{label}: {samples:.4?} us/packet, median {:.4}", samples[3]);
}

fn main() {
    println!("Expected wire: {EXPECTED}");
    measure("Rust LayerStack", || build().unwrap());
    #[cfg(feature = "scripting")]
    {
        let mut engine = rscapy::script::evaluator::ScriptEngine::new();
        let source = r#"raw(IP("192.0.2.1","192.0.2.2")/UDP(12345,53)/Raw("Hello Scapy!"))"#;
        measure("Rhai eval", || {
            engine.eval(source).unwrap().cast::<Vec<u8>>()
        });
    }
}

#[test]
fn matches_scapy_wire_image() {
    assert_eq!(
        build().unwrap(),
        rscapy::packet::standard::workbench::parse_hex(EXPECTED).unwrap()
    );
}
