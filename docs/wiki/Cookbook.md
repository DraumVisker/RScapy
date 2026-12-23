# RScapy cookbook

Run each Rhai block independently: launch `rscapy`, press **F1**, paste the block and press **F5**. Run shell blocks from the repository root with the installed `rscapy` command on `PATH`. The Rust examples also require Cargo. No example sends packets or needs elevated privileges.

## Build and inspect

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
print(pkt.summary());
print(pkt.graph());
print(pkt.getfieldval("dport"));
```

Look for a 33-byte packet and destination port `9000`. Press **Alt+D** to explore field offsets. **Alt+G** opens the graph panel. If your terminal intercepts a key, use the [keyboard map](../KEYBOARD_SHORTCUTS.md).

## Edit without losing the original

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(4000, 9000) / Raw("demo")).build();
let before = raw(pkt);
let draft = packet_draft(pkt);
setfieldval(draft, 0, "ttl", 32);
apply_draft(pkt, draft);
print(pkt.getfieldval("ttl"));
pkt.undo();
print(raw(pkt) == before);
```

Expect `32` then `true`. A draft is a proposed change; applying it creates the revision that undo reverses. Compare bytes rather than relying on summaries alone.

## Read one frame and measure a rate

Start the workspace from the checkout so the sample file resolves.

```rhai
let capture = rdpcap("fixtures/pcap/analysis-arp.pcap", 1);
let packets = PacketList(capture);
print(packets.nsummary());
print(packets.histogram(16));
print(packets.bandwidth(250));
```

The 42-byte frame falls in the 32–47 byte bin. One packet in a 250 ms window corresponds to 4 packets/s and 168 captured bytes/s. This is a bin average, not a link-speed measurement. For callbacks see [offline replay](../ASYNC_SNIFFER.md#offline-examples).

## Compare two directions

```rhai
let a = (IP("192.0.2.1", "192.0.2.2") / UDP(4000, 9000) / Raw("Hello")).build();
let b = (IP("192.0.2.2", "192.0.2.1") / UDP(9000, 4000) / Raw("OK")).build();
let packets = PacketList([a, b]);
print(packets.conversations());
print(packets.sequence());
print(packets.diffplot("length"));
```

The conversation view has two directional edges. The sequence view groups them into one observed session. The size difference is `-3` bytes. Neither view proves that the second packet answered the first.

## Inspect Wi-Fi metadata

```sh
rscapy inspect-unified radiotap 0000080000000000d4000000020000000001
```

The eight-byte RadioTap header precedes an ACK control frame. Look for receiver `02:00:00:00:00:01`. For an input beginning directly with the MAC header use `dot11`, not `radiotap`. [Wi-Fi coverage and limitations](../RSCAPY_HANDBOOK.md#inspect-wi-fi-offline).

## Export a diagram

```sh
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap sequence svg > sequence.svg
rscapy pdfdump udp 1388232800080000 udp.pdf
```

Open the SVG to see direction and the PDF to see field widths. Use fresh paths: shell redirection replaces existing output, whereas `pdfdump` rejects an existing path. See [visualization formats](../VISUALIZATION.md).

## Run the Rust examples

```sh
cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet
cargo run --locked -p rscapy-sdk --no-default-features --example custom_protocol
```

Compare the [standard draft](../../crates/rscapy/examples/offline_packet.rs) with the [independent protocol implementation](../../crates/rscapy/examples/custom_protocol.rs). The latter must round-trip the value `42` without editing the built-in catalog. See [extension contracts](../development/PROTOCOL_DEVELOPMENT.md).
