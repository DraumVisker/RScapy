# Learning RScapy by tracing one packet

[Handbook home](Home.md) · [Recipes](Cookbook.md) · [Keyboard map](../KEYBOARD_SHORTCUTS.md) · [Command reference](../development/COMMANDS.md)

By the end of this course you will be able to explain a packet from its raw bytes, test an edit without losing the original, and distinguish a measured fact from an inference. The examples use RScapy `1.0.0-rc.1`, a release candidate, not a production-ready monitoring tool.

Use a normal account. No chapter needs an interface, F12, administrator privileges or a live capture. **Shell** blocks run in a terminal from the checkout root. **Rhai** blocks are independent: launch `rscapy`, press F1, replace the editor contents with one block, then press F5. F2 focuses the console. Do not paste the Markdown fences.

## 1. Install and identify your tools

Install [Rust and the libpcap prerequisites](../RSCAPY_HANDBOOK.md#install-and-run) first. Cargo may download build dependencies. The packet exercises themselves work offline.

```sh
cargo install --locked --path crates/rscapy-cli --bin rscapy
rscapy --version
rscapy protocol-info udp
rscapy script-eval 'api_counts()'
```

The executable is `rscapy`, not `rscapy-cli`. If it is not found, add Cargo's binary directory (usually `~/.cargo/bin`) to `PATH`. UDP lists four 16-bit fields. Divide 64 bits by eight to predict the header size: **8 bytes**. A registered decoder does not necessarily have an encoder; check the `Encoding` line before trying to construct a layer.

## 2. Build a datagram and predict its size

A layer describes how to interpret part of a byte string. Here IPv4 carries UDP, and UDP carries the ASCII bytes of `Hello`. The `/` operator composes layers; `build()` materializes a packet in memory. It does not send anything.

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
print(pkt.summary());
print(pkt.graph());
print(pkt.getfieldval("dport"));
```

| Offset in this example | Contents | Length |
| --- | --- | ---: |
| 0–19 | IPv4 header without options | 20 |
| 20–27 | UDP header | 8 |
| 28–32 | Application data | 5 |

**Check:** 33 bytes, destination port 9000. Change `Hello` to `OK` and rerun. The packet shrinks to 30 bytes; the payload still starts at 28. Do not reuse these offsets for Ethernet frames or IPv4 headers with options.

## 3. Read the same packet three ways

Rebuild the `Hello` example. Press **Alt+D** to open dissection. Expand IPv4 with Enter if it is collapsed. Select the version field, then click the first hex byte repeatedly. `45` in hexadecimal represents two fields: `4` is the IP version and `5` counts four-byte words in this header. That explains the 20 bytes in chapter 2.

Select UDP `dport`. Bytes 22 and 23 should read `23 28`: network byte order puts the high byte first, so `35 × 256 + 40 = 9000`. In the ASCII pane, locate `Hello` (`48 65 6c 6c 6f`). A dot in that pane can represent a nonprintable byte, not necessarily a literal period.

**Exercise:** collapse UDP and select its port bytes again. The selected field should become visible. An unmapped byte is not evidence that the decoder knows its meaning. See [field selection and exports](../VISUALIZATION.md#graphical-packet-dissection).

## 4. Change one field and prove undo works

With `dport` selected, press **e**, enter `9001`, and press Enter. Press **d** to compare. Offset `0x17` changes from `28` to `29`; a checksum can change too. Return with Esc. Use **u** and **r** to undo and redo. **w** applies the working copy to the workspace, not to an archive. Close without applying to discard the edit.

Now perform a separate edit in Rhai. A draft holds a proposal. Applying it creates the revision that undo can reverse.

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
let original = raw(pkt);
let draft = packet_draft(pkt);
setfieldval(draft, 0, "ttl", 32);
apply_draft(pkt, draft);
print(pkt.getfieldval("ttl"));
pkt.undo();
print(raw(pkt) == original);
```

**Check:** `32`, then `true`. Comparing bytes checks more than comparing summaries. If a field is read-only, use the [supported edit list](../VISUALIZATION.md#edit-a-working-copy) rather than assuming every decoded field can be changed.

## 5. Read a capture without opening an interface

```sh
rscapy inspect-pcap fixtures/pcap/analysis-arp.pcap
```

The fixture contains one Ethernet frame carrying an ARP request. Notice the link-layer header: unlike chapter 2, this packet does not start with IP. An ARP request asks for a mapping; it does not prove that a reply arrived.

```rhai
let capture = rdpcap("fixtures/pcap/analysis-arp.pcap", 1);
let packets = PacketList(capture);
print(packets.nsummary());
print(packets.histogram(16));
print(packets.bandwidth(250));
```

**Check:** 42 captured bytes fall in the 32–47 bin. One frame over 0.25 seconds gives 4 packets/s and 168 captured bytes/s. The divisor is the chosen interval, not a measured link speed. `1` requests a prefix; it is not a claim about the total number of records in an arbitrary file. For bounded callback processing, try [offline replay](../ASYNC_SNIFFER.md#offline-examples).

## 6. Separate direction, order and causality

```rhai
let a = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
let b = (IP("192.0.2.2", "192.0.2.1") / UDP(9000, 49152) / Raw("OK")).build();
let packets = PacketList([a, b]);
print(packets.conversations());
print(packets.sequence());
print(packets.diffplot("length"));
```

There are two directed edges but one grouped UDP session. `NA -3` means the first observation has no predecessor and the second is three bytes shorter. Reverse the list and the difference becomes `+3`. A sequence chart uses timestamps; changing list order does not change timestamps. Neither graph proves an application-level response. See [time, gaps and field selection](../VISUALIZATION.md#fields-gaps-and-time).

## 7. Choose what to share

```sh
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap timeline text - 1
rscapy graph-packet udp 1388232800080000 text
```

The dash leaves the chart parameter empty so `1` selects the first record. The second command starts at UDP, not IPv4. Its header contains source port `0x1388` (5000), destination `0x2328` (9000), length 8 and no payload.

For this synthetic header only, try `rscapy pdfdump udp 1388232800080000 lesson.pdf` with a fresh filename. A second attempt should refuse to overwrite it. Shell redirection with `>` does not offer that protection. Dissection SVG and PNG include packet bytes; charts may identify endpoints. Review [security guidance](../SECURITY.md) before sharing anything.

## 8. Final lab: verify a claim

A colleague says adding two payload bytes always changes the UDP destination port. Test the claim without relying on screenshots.

1. Build two packets with the same IPv4 and UDP fields. Use `Hello` and `Hello!!` as payloads.
2. Predict both lengths, the destination port bytes and the first payload offset.
3. Print both ports and a difference plot. Inspect each packet in the panel. Which fields can change even when endpoints stay the same?
4. Write down what the experiment shows and what it cannot establish about a real network.

### Worked solution

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
let other = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello!!")).build();
print(pkt.getfieldval("dport"));
print(other.getfieldval("dport"));
let packets = PacketList([pkt, other]);
print(packets.plot("length"));
print(packets.diffplot("length"));
```

Expect `9000` twice, lengths `33 35`, and differences `NA 2`. Both destination ports remain `23 28` and both payloads start at byte 28. Length fields change and checksums may change. One counterexample disproves the claim. It says nothing about delivery: no packet left the process. To inspect the second packet, append `let inspect_target = "other";`, rerun and open Alt+D.

## Where to go next

- **Analyst:** [Wi-Fi metadata](../RSCAPY_HANDBOOK.md#inspect-wi-fi-offline), [charts](../VISUALIZATION.md) and [capture retention](../USER_GUIDE.md#retention-and-privacy). Pausing the dashboard does not stop recording.
- **Script author:** [recipes](Cookbook.md), [API status](../development/COMMANDS.md) and [differences from Scapy](../development/SCAPY_COMPATIBILITY.md). Planned entries are not callable.
- **Rust developer:** [SDK walkthrough](../RSCAPY_HANDBOOK.md#use-the-rust-sdk), [custom protocol](../RSCAPY_HANDBOOK.md#extend-the-catalog) and [resource measurements](../development/BENCHMARKS.md).
- **Stuck?** Check the [troubleshooting guide](../RSCAPY_HANDBOOK.md#troubleshooting-and-safety). For a reproducible report, include the version, a minimal synthetic example, expected output and actual output.
