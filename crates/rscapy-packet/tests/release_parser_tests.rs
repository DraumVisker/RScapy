use rscapy_packet::standard::unified;

#[test]
fn supported_roots_handle_short_inputs() {
    for protocol in [
        "ethernet", "arp", "rarp", "ipv4", "ipv6", "udp", "tcp", "dns",
    ] {
        for length in 0..64 {
            let bytes = vec![0u8; length];

            let _result = unified::decode(protocol, &bytes);
        }
    }
}

#[test]
fn supported_roots_handle_uniform_bytes() {
    for protocol in [
        "ethernet", "arp", "rarp", "ipv4", "ipv6", "udp", "tcp", "dns",
    ] {
        for value in [0u8, 1, 16, 64, 127, 128, 255] {
            let bytes = vec![value; 128];

            let _result = unified::decode(protocol, &bytes);
        }
    }
}

#[test]
fn supported_roots_handle_deterministic_inputs() {
    let mut seed = 123456789u64;

    for length in 1..128 {
        let bytes = (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;

                seed as u8
            })
            .collect::<Vec<_>>();

        for protocol in ["ethernet", "ipv4", "ipv6", "udp", "tcp", "dns"] {
            let _result = unified::decode(protocol, &bytes);
        }
    }
}
