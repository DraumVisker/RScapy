# RScapy Rust SDK

Build, decode and inspect packets in Rust. Install with `cargo add rscapy-sdk` and use the `rscapy` library facade for application code. The other `rscapy-*` libraries are version-matched components; no CLI or terminal UI is required.

## Offline use

```toml
[dependencies]
rscapy-sdk = { version = "1.1.0", default-features = false }
```

```rust
use rscapy::prelude::*;

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::standard()?;
    let mut draft = PacketDraft::new();
    let ip = Fields::from([
        ("src".into(), FieldValue::Bytes(vec![192, 0, 2, 1])),
        ("dst".into(), FieldValue::Bytes(vec![192, 0, 2, 2])),
        ("ttl".into(), FieldValue::Unsigned(64)),
    ]);
    draft.push_layer(&catalog, "ipv4", ip)?;
    draft.push_layer(&catalog, "udp", Fields::from([
        ("sport".into(), FieldValue::Unsigned(49152)),
        ("dport".into(), FieldValue::Unsigned(9000)),
    ]))?;
    draft.set_payload(&catalog, b"RScapy SDK".to_vec())?;
    let packet = draft.build(&catalog, WirePolicy::default())?;
    assert_eq!(packet.bytes.len(), 38);
    Ok(())
}
```

The example constructs bytes in memory and sends nothing. Default features include `network-io`, `pcap`, `sessions` and `scripting`. Install libpcap development files for the default build. Live networking is experimental and requires authorization. The stable contract covers documented offline workflows, not production monitoring or enforcement.

[Handbook](https://github.com/DraumVisker/RScapy/wiki) · [Source](https://github.com/DraumVisker/RScapy) · [Security](https://github.com/DraumVisker/RScapy/security)

Licensed under MIT OR Apache-2.0.
