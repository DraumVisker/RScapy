# RScapy Rust SDK

Build, decode and inspect packets in Rust. Use the `rscapy` library facade for application code. No CLI or terminal UI is required.

## Offline use

For RScapy 1.2.0, use the exact registry dependency below when available. For a local checkout, replace `version = "=1.2.0"` with `path = "/path/to/RScapy/crates/rscapy"`.

```toml
[dependencies]
rscapy-sdk = { version = "=1.2.0", default-features = false }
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

The SDK’s `LayerSpec` still has six variants: `Ethernet`, `Ipv4`, `Ipv6`, `Udp`, `Tcp` and `Raw`. The separate `rscapy_packet::standard::composition::extended::LayerSpec` requires a direct dependency on `rscapy-packet` 1.2.0.

The example constructs bytes in memory and sends nothing. Default features include `network-io`, `pcap`, `sessions` and `scripting`. Install libpcap development files for the default build. Live networking is experimental and requires authorization. The stable contract covers documented offline workflows, not production monitoring or enforcement.

[Handbook](https://github.com/DraumVisker/RScapy/wiki) · [Source](https://github.com/DraumVisker/RScapy) · [Security](https://github.com/DraumVisker/RScapy/security)

RScapy is independently developed and maintained by DraumVisker. External code contributions are not currently accepted. Bug reports, feature suggestions, and responsible security disclosures are welcome.

[☕ Buy Me a Coffee](https://github.com/DraumVisker/RScapy/wiki/Support-RScapy)

Licensed under MIT OR Apache-2.0.
