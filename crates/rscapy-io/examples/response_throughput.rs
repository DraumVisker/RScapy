use std::{hint::black_box, time::Instant};

use rscapy_io::{response::matches_response, transmit::validated::WireKind};

fn main() {
    let mut request = [0; 28];

    request[0] = 0x45;
    request[3] = 28;
    request[9] = 17;

    request[12..16].copy_from_slice(&[192, 0, 2, 1]);
    request[16..20].copy_from_slice(&[192, 0, 2, 2]);

    request[20..22].copy_from_slice(&49152_u16.to_be_bytes());

    request[22..24].copy_from_slice(&9000_u16.to_be_bytes());

    request[24..26].copy_from_slice(&8_u16.to_be_bytes());

    let mut reply = request;

    reply[12..16].copy_from_slice(&request[16..20]);
    reply[16..20].copy_from_slice(&request[12..16]);

    reply[20..22].copy_from_slice(&request[22..24]);
    reply[22..24].copy_from_slice(&request[20..22]);

    let start = Instant::now();

    let iterations = 100_000;

    for _ in 0..iterations {
        assert!(black_box(
            matches_response(
                WireKind::Ipv4,
                black_box(&request),
                WireKind::Ipv4,
                black_box(&reply),
            )
            .unwrap()
        ));
    }

    let elapsed = start.elapsed();

    println!("Offline UDP matches: {iterations} | elapsed: {elapsed:?}");
}
