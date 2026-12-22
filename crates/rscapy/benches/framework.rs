use rscapy::prelude::*;
use std::hint::black_box;
use std::time::{Duration, Instant};

fn measure<T>(name: &str, operation: impl Fn() -> T) {
    let run = |budget: Duration| {
        let start = Instant::now();
        let mut count = 0_u64;
        loop {
            black_box(operation());
            count += 1;
            let elapsed = start.elapsed();
            if elapsed >= budget {
                return elapsed.as_secs_f64() * 1e9 / count as f64;
            }
        }
    };

    run(Duration::from_millis(100));
    let mut samples = [0.0; 5];
    for sample in &mut samples {
        *sample = run(Duration::from_millis(200));
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{name}: median {:.0} ns/op (range {:.0}–{:.0})",
        samples[2], samples[0], samples[4]
    );
}

fn main() {
    // Same offline fixture as offline_sdk_build_and_decode in tests/sdk_tests.rs.
    let ip = LayerStack::new(LayerSpec::Ipv4 {
        source: "192.0.2.1".parse().unwrap(),
        destination: "192.0.2.2".parse().unwrap(),
    })
    .unwrap();
    let udp = LayerStack::new(LayerSpec::Udp {
        source: 49152,
        destination: 9000,
    })
    .unwrap();
    let raw = LayerStack::new(LayerSpec::Raw(b"SDK".to_vec())).unwrap();
    let wire = ip
        .compose(&udp)
        .unwrap()
        .compose(&raw)
        .unwrap()
        .build()
        .unwrap();
    let catalog = Catalog::standard().unwrap();
    let decode = || {
        catalog
            .decode(&wire.protocol, black_box(&wire.bytes))
            .unwrap()
    };
    let packet = decode();
    assert_eq!(packet.layers.len(), 2);
    assert_eq!(packet.payload, b"SDK");

    let encode = || {
        catalog
            .encode(black_box(&packet), WirePolicy::default())
            .unwrap()
    };
    let roundtrip = || {
        PacketDraft::from_wire(&catalog, &wire.protocol, black_box(&wire.bytes))
            .unwrap()
            .build(&catalog, WirePolicy::default())
            .unwrap()
    };
    assert_eq!(encode().bytes(), wire.bytes);
    assert_eq!(roundtrip().bytes, wire.bytes);

    measure("catalog decode", decode);
    measure("catalog encode", encode);
    measure("draft roundtrip", roundtrip);
    measure("clone and edit TTL", || {
        let mut copy = black_box(&packet).clone();
        catalog
            .set_field(&mut copy, 0, "ttl", FieldValue::Unsigned(32))
            .unwrap();
        copy
    });
    let report = inspect(
        &packet,
        wire.bytes.len(),
        &catalog.registry,
        &catalog.limits,
    )
    .unwrap();
    let diagram =
        rscapy::packet::analysis::dissection::Dissection::from_report(&wire.bytes, &report);
    assert!(!diagram.fields.is_empty());
    measure("dissection SVG", || black_box(&diagram).svg().unwrap());
}
