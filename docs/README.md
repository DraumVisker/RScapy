# RScapy

**Native Rust Packet Manipulation, Dissection & Network Analysis Framework**

[![Latest release](https://img.shields.io/github/v/release/DraumVisker/RScapy?label=GitHub%20release&cacheSeconds=300)](https://github.com/DraumVisker/RScapy/releases/latest)
[![crates.io application](https://img.shields.io/crates/v/rscapy?label=rscapy&logo=rust&cacheSeconds=300)](https://crates.io/crates/rscapy)
[![Application downloads](https://img.shields.io/crates/d/rscapy?label=rscapy%20downloads)](https://crates.io/crates/rscapy)
[![crates.io SDK](https://img.shields.io/crates/v/rscapy-sdk?label=rscapy-sdk&logo=rust&cacheSeconds=300)](https://crates.io/crates/rscapy-sdk)
[![SDK downloads](https://img.shields.io/crates/d/rscapy-sdk?label=rscapy-sdk%20downloads)](https://crates.io/crates/rscapy-sdk)
[![SDK documentation](https://docs.rs/rscapy-sdk/badge.svg)](https://docs.rs/rscapy-sdk/latest/rscapy/)
![Language](https://img.shields.io/badge/language-Rust-orange)
[![Status: stable offline](https://img.shields.io/badge/status-stable%20%28offline%29-brightgreen)](development/RELEASE_SCOPE.md)
[![Live capture: loopback tested](https://img.shields.io/badge/live%20capture-loopback%20tested-blue)](development/STABLE_RELEASE_GATES.md#live-networking-qualification)
[![Live transmission: experimental](https://img.shields.io/badge/live%20transmission-experimental-orange)](development/STABLE_RELEASE_GATES.md#live-networking-qualification)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

## RScapy vs Scapy — Benchmark

**Historical offline benchmark (IPv4/UDP): build fresh layers and serialize to bytes, including checksums.** All three paths produced the same 40 bytes. Lower is better. Each column is the median of seven batches of 10,000 packets, in microseconds per packet.

| Workflow | Run 1 (µs/packet) | Run 2 (µs/packet) | When to use it |
| --- | ---: | ---: | --- |
| RScapy Rust SDK, release build | 0.243 | 0.287 | Build packets repeatedly inside a Rust application |
| RScapy Rhai, reusable engine | 6.160 | 6.122 | Experiment with `/`, inspect fields and undo edits in Dracula |
| Scapy 2.8.0, CPython 3.14.10 | 216.776 | 212.161 | Keep existing Python tooling or use Scapy's wider protocol catalog |

On this fixture, the Rhai path took about **1/35 of the Scapy time** in both runs. The Rust SDK uses compiled `LayerStack` calls. Rhai parses an expression each time; Python's `timeit` compiles its statement once. These numbers exclude startup, display, capture and transmission. They do **not** predict network throughput or the speed of other protocols. Measurements used an unreleased checkout on one Intel Core i7-12700H logical CPU under Arch Linux.

[Reproduce the benchmark and see sample ranges](development/BENCHMARKS.md#scapy-comparison) · [Read the Rust example](../crates/rscapy/examples/compare_udp.rs)

[Compare the three code examples](#same-packet-three-workflows)

## Installation and release status

**[Latest GitHub release](https://github.com/DraumVisker/RScapy/releases/latest)** · [Release notes](CHANGELOG.md) · [Install from source](#install-with-cargo)

The Linux x86-64 binary requires `libpcap.so.0.8`. On Arch Linux with `libpcap.so.1`, use the source installation below.

RScapy is a native Rust framework for constructing, dissecting, inspecting, editing, comparing, capturing and visualizing network packets. Inspired by Scapy, it combines a modular packet-processing SDK, an embedded Rhai scripting runtime and an integrated terminal workspace called **Dracula**.

Packet manipulation is the central purpose of RScapy. Packet capture, protocol inspection, visualization and network I/O complement that foundation rather than replace it.

> [!WARNING]
> **Stable for documented offline workflows.** Live capture and transmission are under active development and are not production-ready. Some protocols and scripting entries have partial support. Do not rely on RScapy for production-critical monitoring, security enforcement or other safety-critical operations.

**Version 1.2.0:** 24 registered protocol entries, including six decode-only Wi-Fi entries. Since 1.1.0: [RARP requests and replies](RSCAPY_HANDBOOK.md#inspect-rarp-offline) on Ethernet and VLAN.

**Offline changes in 1.2.0:** Press **F1**, then **F11** for optional [Vim-style editing](KEYBOARD_SHORTCUTS.md#vim-style-editing). Native Rhai remains the default. Use `rscapy --scapy-views` in Dracula or `rscapy script-eval --scapy-views 'hexstr(hex_bytes("4869"))'` for selected Scapy-style defaults. Try the [native replay and fragmentation walkthrough](RSCAPY_HANDBOOK.md#replay-and-fragment-in-memory) for packet edits, filtering and option-aware IPv4 reassembly. These changes do not enable network access or run Python.

**Historical 1.0.0 validation:** [Release validation](https://github.com/DraumVisker/RScapy/actions/runs/51157858880) passed, including 1,109 workspace tests. The [offline benchmark report](development/BENCHMARKS.md) covers packet processing, rendering and synthetic recording. It does not establish live-network capacity or loss-free acquisition.

[Screenshots](#screenshots) · [Quick start](#quick-start) · [Why RScapy?](#why-rscapy) · [Scapy benchmark](#rscapy-vs-scapy--benchmark) · [Features](#features) · [Protocols](#protocols) · [CLI](#cli-command-index) · [API](#scripting-api-index) · [SDK](#rust-sdk-and-extensions) · [Feedback](#independent-development)

## Documentation

Start with the [step-by-step packet course](wiki/Packet-Course.md), the [handbook](RSCAPY_HANDBOOK.md#install-and-run) or the [offline cookbook](wiki/Cookbook.md). The [documentation index](wiki/Home.md) works directly in this repository. The [GitHub Wiki](https://github.com/DraumVisker/RScapy/wiki) is the publication destination. Run `cargo xtask wiki` to prepare all pages locally; see [maintaining the Wiki](development/WIKI.md). No documentation website is required.

## Why RScapy?

RScapy is designed for network engineers, security researchers, protocol developers, students and Rust applications that need controlled, repeatable packet analysis and manipulation. Its design emphasizes explicit ownership, inspectable packet revisions, composable protocol components and a unified interactive workflow.

### Same packet, three workflows

**You can keep the `/` syntax.** Start in Dracula or run this command to build and inspect an IPv4/UDP packet. It needs no interface, elevated privileges or Rust project. The payload is plain text, not a DNS query, even though the destination port is 53.

```sh
rscapy script-eval 'let p = (IP("192.0.2.1", "192.0.2.2") / UDP(12345, 53) / Raw("Hello Scapy!")).build(); p.show()'
```

In Scapy, the equivalent offline construction is:

```python
from scapy.all import IP, UDP, Raw
p = IP(src="192.0.2.1", dst="192.0.2.2", id=0) / UDP(sport=12345, dport=53) / Raw(b"Hello Scapy!")
wire = bytes(p)
```

Prefer Rust? With the [1.2.0 SDK](development/SDK_RELEASE_GUIDE.md), the same packet uses typed addresses and ports. `compose` and `build` return errors for invalid stacks at runtime.

```rust
use rscapy::prelude::{LayerSpec, LayerStack};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ip = LayerStack::new(LayerSpec::Ipv4 {
        source: "192.0.2.1".parse()?,
        destination: "192.0.2.2".parse()?,
    })?;
    let udp = LayerStack::new(LayerSpec::Udp { source: 12345, destination: 53 })?;
    let data = LayerStack::new(LayerSpec::Raw(b"Hello Scapy!".to_vec()))?;
    let packet = ip.compose(&udp)?.compose(&data)?.build()?;
    assert_eq!(packet.bytes.len(), 40);
    Ok(())
}
```

### Architectural and workflow advantages

| Area | RScapy | Scapy |
| --- | --- | --- |
| Runtime | Compiled Rust core with embedded Rhai scripting | Python runtime and Python-native scripting |
| Rust integration | Direct Rust SDK, typed fields, traits and Cargo feature selection | Python-native library; Rust integration typically requires a language boundary |
| Interactive workflow | Integrated editor, console, history, completion, inspector, hexadecimal viewer, graphs and capture dashboard | Interactive Python shell and visualization utilities |
| Packet editing | Dedicated packet documents with original bytes, bounded undo/redo, reset and explicit comparison | Flexible Python packet objects and field manipulation |
| Capture workflow | Integrated disk-first continuous recording with a separate bounded display cache | Mature sniffing, asynchronous sniffing and capture-file APIs; recording and presentation can be composed in Python |
| Network authorization | Explicit one-shot authorization in the interactive runtime, in addition to operating-system permissions | Network access is governed by the operating system and the user's program |
| Resource controls | Explicit limits for packet operations, collections, decoding and script evaluation | Flexible Python workflows with resource management determined by the selected APIs and application |
| Visualization | Built-in terminal graphs, field-to-byte dissection panel, standalone SVG, and metadata-only PDF/PS field layouts | Packet graphs, plots and graphical PDF/PS dumps using supported optional dependencies |
| Protocol extensions | Rust traits, typed schemas, catalog bindings and checked dependency graphs | Extensive Python layer definitions, field classes and bindings |
| Protocol coverage | 24 registered entries in 1.2.0; 28 in the unreleased build. Codec coverage is partial. | Much broader and more mature protocol and contributed-layer ecosystem |
| Live request/response | Offline response matching; live request/response not yet implemented | Established live send/receive and answer-matching APIs |
| Distribution | Native executable and feature-selectable Rust SDK on crates.io | Established Python package and ecosystem |

These distinctions describe RScapy's design choices, not features that Scapy could never reproduce. Scapy remains the stronger choice when broad protocol coverage, mature live request-response workflows or compatibility with existing Python scripts are required. RScapy is not a drop-in replacement for Scapy and does not execute Python Scapy scripts.

### Performance and safety philosophy

The compiled Rust architecture is intended to support efficient packet processing and predictable resource management. Rust's ownership and type system, checked field operations and bounded processing provide useful foundations for defensive engineering. They do not prove that the entire application is vulnerability-free or that native code always outperforms Python.

Reproducible offline benchmarks are documented in [BENCHMARKS.md](development/BENCHMARKS.md). No general speedup, throughput advantage, memory advantage or zero-packet-loss claim is made against Scapy without comparable measurements.

Reference: [Scapy introduction](https://scapy.readthedocs.io/en/stable/introduction.html) and [Scapy usage guide](https://scapy.readthedocs.io/en/stable/usage.html).

## Screenshots

The following screenshots show the running RScapy terminal application using a synthetic IPv4/UDP packet with a 27-byte payload (55 bytes in total). They are actual application screenshots, cropped only at the outer edges.

### Dracula workspace

The integrated workspace combines a multiline script editor, execution console, protocol inspector and hexadecimal byte viewer in one terminal interface.

![Dracula workspace showing IPv4 and UDP fields, script execution and hexadecimal bytes](../assets/screenshots/dracula-workspace.png)

### Terminal graphs

The read-only graph panel provides nine views: layers, conversations, timeline, sequence, afterglow, protocols, histogram, bandwidth and length. Open it with **Alt+G**. The screenshot shows a single 55-byte packet in the corresponding histogram bucket.

![Packet size histogram in the terminal graph panel](../assets/screenshots/graphs-histogram.png)

### Graphical packet dissection

The interactive dissection panel groups decoded values by layer and links verified bit locations to hex and ASCII. Press **Enter** to fold a layer, **e** to edit a supported unsigned raw IP field, **d** to compare bytes, **u/r** for undo/redo and **w** to apply the working copy to the workspace. Saved capture records are never overwritten. Selecting the IPv4 version field highlights its containing byte. The example contains 17 decoded fields. Open the panel with **Alt+D** after constructing or selecting a packet.

![Graphical packet dissection highlighting the IPv4 version field and its corresponding hexadecimal byte](../assets/screenshots/graphical-dissection.png)

This screenshot confirms the field-to-byte display for the illustrated packet; it does not establish that every export format, reverse-selection operation or malformed live-capture path has passed acceptance testing.

## Quick start

### Install with Cargo

Use current stable Rust (edition 2024), a C linker, pkg-config and libpcap development files. For the [application](https://crates.io/crates/rscapy) and SDK examples, install from crates.io:

```sh
cargo install rscapy --locked
rscapy
```

To build from the matching GitHub tag:

```sh
cargo install --locked --git https://github.com/DraumVisker/RScapy.git --tag v1.2.0 --bin rscapy rscapy
rscapy --version
rscapy --help
```

Already have a checkout? Run this instead from the workspace root. See the [installation guide](RSCAPY_HANDBOOK.md#install-and-run) for Linux prerequisites and uninstall instructions.

```sh
cargo install --locked --path crates/rscapy-cli --bin rscapy
# Ensure $HOME/.cargo/bin is on PATH.
rscapy --version
rscapy protocol-list
rscapy inspect-pcap fixtures/pcap/analysis-arp.pcap
```

The included capture contains a 42-byte Ethernet/ARP record. These examples need no live network permissions. The installed executable is `rscapy`. Inside the checkout, `cargo rscapy` remains a development shortcut.

### Linux live-capture permissions

Offline operations require no raw-socket privileges. For authorized live capture, a trusted release executable may require `CAP_NET_RAW` on Linux:

```sh
sudo setcap cap_net_raw=ep "$(command -v rscapy)"
getcap "$(command -v rscapy)"
rscapy
```

This capability also permits raw packet transmission. Grant it only to a trusted binary and remove it with `sudo setcap -r "$(command -v rscapy)"` when no longer needed. Reinstalling or replacing the executable may remove the capability. The permission commands above use a POSIX-compatible shell; in Fish, use `(command -v rscapy)` instead of `$(command -v rscapy)`. F12 grants a separate, one-shot application-level authorization; it does not change operating-system privileges.

### Choose an interface

| Start with | What it opens |
| --- | --- |
| `rscapy` | **Dracula workspace** — multiline Rhai editor, console, history, help, packet inspector, hex viewer, and capture dashboard |
| `rscapy workbench` | **Packet workbench** — offline inspection, editing, normalization, comparison, and history |
| `rscapy shell` | **Interactive shell** — named byte buffers, checksums, byte edits, and saved sessions |
| `rscapy tui` | **Alternate terminal UI** — separate from the default Dracula workspace |
| `rscapy script-eval 'api_counts()'` | **One-shot Rhai evaluation** — run a script and print the result |

### Build, edit, and undo a packet

Open the default workspace, press **F1** to focus the editor, paste this Rhai script, and press **F5**. It builds a packet in memory and sends nothing.

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build();
let draft = packet_draft(pkt);
setfieldval(draft, 0, "ttl", 32);
apply_draft(pkt, draft);
print(pkt.getfieldval("ttl"));
pkt.undo();
print(pkt.summary());
```

Expect `32`, followed by a summary of a 33-byte IPv4/UDP packet with five payload bytes. To inspect a saved capture instead:

```sh
rscapy script-eval 'let cap = rdpcap("fixtures/pcap/analysis-arp.pcap", 1); PacketList(cap).nsummary()'
```

## Features

### Packet and conversation graphs

Use `pkt.graph()` to see layer order, byte offsets, and sizes. Use `PacketList(cap).conversations()` to see who sent packets to whom. Repeated flows share an arrow; reverse traffic has its own arrow. Packet numbers are zero-based. The diagram shows observed traffic, not proof of a request/response relationship.

![RScapy conversation diagram showing four example packets between three endpoints](../assets/conversations.svg)

```sh
rscapy graph-pcap fixtures/pcap/analysis-arp.pcap svg > conversations.svg
rscapy graph-packet ipv4 450000210001000040110000c0000201c0000202c0002328000d000048656c6c6f svg > packet.svg
```

Open the SVG files in a browser. Omit `svg` for terminal output or use `dot` for Graphviz. No external renderer is required for SVG. See [graph examples and limits](RSCAPY_HANDBOOK.md#draw-packet-and-conversation-graphs).

### Charts, session diagrams, and printable layouts

- Compare lengths or numeric fields with `plot()`, `multiplot()`, and `diffplot()`. Missing fields leave gaps.
- Explore packet order with `timeline()`, group both directions of observed sessions with `sequence()`, or trace source → event → destination with `afterglow()`. These views do not reconstruct streams.
- Count packets by protocol with `protocols()`, group sizes with `histogram()`, and measure bytes and packets per second with `bandwidth()`.
- Export a packet's field names, offsets, and widths with `pdfdump()` or `psdump()`. Neither writes field values nor replaces an existing file.
- In Dracula, run a script defining `packets` or `capture`, then press **Alt+G**. Use **Tab** to switch views, arrows to select and pan, **+ / -** to zoom, and **Esc** to return.

```sh
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap timeline text - 1
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap protocols svg > protocols.svg
rscapy pdfdump udp 1388232800080000 udp.pdf
```

![Packet lengths and UDP lengths for ten synthetic packets](../assets/multiplot.svg)

List views accept up to 32 packets and 128 headers. See the [visualization guide](VISUALIZATION.md) for all formats, controls, limits, and runnable scripts.

### Packet construction, editing, and history

- **Construction:** protocol-specific builders, typed `Fields`, ordered `LayerStack` composition, Scapy-style `/` stacking, raw payloads, and editable `PacketDraft` objects. Composition supports selected Ethernet, IPv4/IPv6, TCP/UDP, and payload combinations.
- **Draft operations:** import complete wire packets, add, insert, replace, or remove layers, set or remove payloads, update fields, build wire bytes, and apply changes to an existing packet. Failed draft edits leave the previous state intact.
- **Typed edits:** supported IP fields, transport ports, TCP sequence and acknowledgment numbers, and window values. Metadata checks reject incompatible types, out-of-range numbers, incorrect fixed byte lengths, and edits to internal fields.
- **Byte and layer editing:** bounded slicing, insertion, replacement, deletion, layer extraction, and raw layer-range insertion and removal. Raw edits do not automatically repair every dependent field.
- **Packet lifecycle:** independent copies, original-byte snapshots, creation and capture timestamps, wire length, link type, modification tracking, bounded undo/redo, reset, byte comparison, and hex differences.
- **Serialization:** automatic, manual, and raw wire modes; validation policies; supported length and checksum calculation; explicit wire values; and IP normalization. Supported IPv6 extension edits repair Next Header links, payload lengths, and transport checksums.

### Dissection and analysis

- **Layer navigation:** lookup by name, index, or occurrence; first and last layers; payload and parent navigation; detached layer snapshots; a virtual `Raw` view of trailing bytes; and selected Scapy field aliases. Only supported fields are writable.
- **Inspection:** typed field reads, field descriptions, bit and byte spans, selected-field highlighting, absolute offsets, layer trees, summaries, detailed views, annotated hex dumps, and JSON reports.
- **Diagnostics:** structural findings, severity levels, offsets, suggested checks, checksum warnings, declared packet boundaries, capture truncation, trailing bytes, and option parsing.
- **Display helpers:** `show2()` previews standard encoding without committing changes. `sprintf()` supports a bounded formatting subset. Hex utilities convert, compare, and display packet bytes, blobs, and supported stacks.
- **Packet collections:** `PacketList` supports arrays and capture imports, independent copies, iteration, positive and negative indexing, slicing, filtering, layer projection, insertion at the end, removal, clearing, numbered summaries, detailed reports, and hex dumps. The limit is 32 packets per list.

### Offline capture files

- Read and write PCAP and PCAPNG, browse records, inspect individual packets, replace compatible record bytes, and export through atomic file writes.
- In the development build, a PCAPNG collection retains per-packet interface IDs across byte edits and export. Use PCAPNG for captures with nonzero interface IDs. See [capture metadata and precision limits](development/FEATURES.md#capture-and-network-io).
- Retain capture timestamps, captured and original lengths, and link types. A decoded packet is an independent copy; replacing a capture record is explicit.
- `CaptureCollection` accepts regular files up to 64 MiB and holds at most 32 records. A full read rejects excess records. `rdpcap(path, count)` reads a prefix of 1–32 records; it does not bypass the file-size limit.
- Standard capture roots: Ethernet (`1`), raw IP (`12` or `101`), IEEE 802.11 (`105`), RadioTap (`127`), IPv4 (`228`), and IPv6 (`229`). For custom link types, pass `catalog.link_types()` to `write_pcap_with_links` or `write_pcapng_with_links`. Rhai uses the active catalog. Both collection writers require a single file link type.

### Live capture, network I/O, and response matching

- **Capture:** bounded synchronous capture, background jobs, nonblocking status polling, cooperative cancellation, and result collection.
- **Rust capture SDK (`pcap` feature):** `CaptureEngine` manages independent jobs with reusable `CaptureProfile` settings. `CaptureStream` reads bounded PCAP or single-link PCAPNG input one record at a time. `PcapWriter` creates new classic PCAP files; `CaptureArchive` records PCAPNG segments and `ArchiveReader` provides indexed access.
- **Continuous dashboard:** manual interface selection, BPF filter configuration, foreground/background switching, continuous PCAPNG recording, raw previews, packet selection, structured inspection, and display pause/resume.
- **Recording:** received, saved, and truncated frame counters; kernel drop statistics where available; retention of truncated frames; and a bounded display cache separate from the archive. Hiding or pausing the display does not stop recording. **Ctrl+X** stops capture.
- **Network backends:** interface discovery, selected interface addresses, transmission preview, in-memory transport, native Ethernet transmission, and Linux IPv4 transmission. Live operations depend on platform support and OS permissions. The interactive runtime requires explicit one-shot authorization.
- **Offline responses:** In-memory candidate matching and bounded response collections. RScapy 1.2.0 covers selected UDP, TCP acknowledgment and ICMPv4/ICMPv6 echo cases. Live request/response is not implemented.

Use live features only on networks and systems you are authorized to access. Run the application as a regular user. See the [capture guide](USER_GUIDE.md) and [security policy](SECURITY.md).

### Continuous capture dashboard and live metrics

The dashboard is designed to keep acquisition independent of the visible workspace. Recording continues while the dashboard is hidden or the display is paused.

- Select a network interface, capture BPF and a new PCAPNG output path manually.
- Inspect live received, saved and truncated counters, available kernel-drop statistics, packet rates, captured-byte rates and packet-size histograms.
- Switch the metrics window between 10, 30, 60 and 300 seconds; freeze metrics without stopping acquisition.
- Pause or resume recent packet rows; inspect raw bytes and attempt structured packet selection.
- Apply display-only numeric filters without modifying capture BPF or archived records.
- Bookmark up to 64 records during the current capture session.
- Press **h** in the [live dashboard](../crates/rscapy-tui/LIVE_DASHBOARD.md#browse-saved-packets-during-recording) to browse a snapshot of saved packets beyond the recent cache, including rotated segments. **Enter** copies a supported record into the editor without modifying the archive.
- Export metrics as CSV or JSON without exporting packet contents.
- Configure optional archive byte quotas and file rotation by size or packet count, with an optional maximum file count. Existing capture segments are not automatically deleted or overwritten.

Use **Ctrl+Shift+S** for configuration, **Ctrl+Shift+C** or **Ctrl+Shift+B** to open or hide the dashboard, **F12** to authorize starting, and **Ctrl+X** to request a stop. Terminal shortcuts may intercept some combinations. See the [dashboard guide](../crates/rscapy-tui/LIVE_DASHBOARD.md).

For a selected packet, [edit a copy and check a background send](../crates/rscapy-tui/LIVE_DASHBOARD.md#edit-a-copy-during-recording). The single background slot requires separate one-shot authorization and never retries a submission.

Malformed, unknown and truncated network content should be retained as delivered to the recorder; missing wire bytes cannot be reconstructed. A bounded display cache is not the complete archive. Kernel drops, hardware limitations, capture filters, storage failures and quota limits can prevent complete acquisition. RScapy does not guarantee lossless capture.

### AsyncSniffer

The Rhai `AsyncSniffer` interface supports bounded offline replay or background live acquisition, lifecycle polling, cancellation, cached results and selected callbacks (`started_callback`, `lfilter`, `prn`, `stop_filter`). Offline processing is synchronous by default. RScapy 1.2.0 also supports cancellable offline replay with `interval_ms` and [memory-only transmission](RSCAPY_COMMANDS.md#bounded-packet-transmission). Worker packet callbacks execute on the script thread when the captured batch is collected, not continuously on the capture worker. The current batch limit is 32 records and the live timeout is at most 2,000 ms. This API is separate from continuous dashboard recording. See [AsyncSniffer](ASYNC_SNIFFER.md).

### Sessions and reassembly

The Rust SDK includes flow statistics, bounded fragment buffers, bidirectional TCP flow tracking, sequence-aware reassembly, retransmission detection, overlap checks, FIN/RST observation, session expiration, and length-prefixed application message framing. `TcpBindings` can promote complete segments. These are not a full TCP endpoint state machine or automatic capture-wide session reconstruction.

### Scripting and interactive tools

**Rhai in 1.2.0:** `lsc()` lists callable signatures with descriptions. See the [offline command examples](development/SCAPY_COMPATIBILITY.md#offline-command-examples) for local protocol selectors, hex import, checksums, PEM conversion and IPv4 reassembly.

| Interface | Features |
| --- | --- |
| Rhai runtime | Resource-limited evaluation, script variables, packet and byte operations, drafts, capture access, API discovery, signatures, status, help, and completion |
| Dracula editor | Multiline editing, Dracula syntax colors for keywords, constructors, strings, numbers, functions, and comments; searchable command palette; selectable completion; console and execution history |
| Dracula inspector | Capture packet selection, expandable protocol tree, layer navigation, semantic field styling, protocol-aware hex colors, selected-layer hex, and absolute offsets |
| Workspace controls | Navigation bar, visible network authorization state, keyboard focus, resizable panels, layout reset, independent scrolling, mouse wheel support, and overflow scrollbars |
| Packet workbench | Load and inspect bytes, view fields and hex, perform raw and structured edits, resolve dependencies, normalize, compare, undo, redo, reset, and review command history |
| Shell | Named buffers, variable listing and removal, copying, length, checksums, hex and ASCII views, append, patch, insert, remove, resize, XOR, completion, history, scrollback, and session save/restore |

**Workspace shortcuts:** **F4** help · **F5** execute · **F6** inspector · **F7** hex · **F8** completion · **Ctrl+P** command palette · **Ctrl+T** protocol tree · **F10** exit · **F11** toggle Vim-style editing in the focused editor. See the [complete keyboard map](KEYBOARD_SHORTCUTS.md).

## Protocols

The **unreleased** unified registry contains **28 entries**, including ten decode-only Wi-Fi entries. The four additions since 1.2.0 cover association and reassociation requests and responses. Registration means the framework recognizes a layer, not that every field is writable or every message can be constructed. `Raw` is a payload view, not an additional registry entry.

The [offline registry tests](../crates/rscapy-packet/tests/protocol_foundation_tests.rs) exercise one standalone header per entry, reject truncated header prefixes and check decoded field budgets. Eighteen fixtures round-trip byte for byte; the ten Wi-Fi codecs explicitly reject encoding. ICMP and ICMPv6 keep message-specific bytes after the four-byte common header as payload. DHCPv4 fixed-header and message-type edits preserve the original option layout. Other option changes can rebuild it without padding. See [protocol coverage and limits](development/FEATURES.md#protocols-and-packet-inspection).

| Family | Registered IDs | Current coverage |
| --- | --- | --- |
| Link layer | `ethernet`, `vlan`, `arp`, `rarp` | Ethernet II, IEEE 802.1Q VLAN tags, ARP and RARP inspection, and selected frame builders |
| Network and control | `ipv4`, `ipv6`, `icmp`, `icmpv6` | Header dissection, IPv4 options, selected construction, field edits, and checksum handling |
| IPv6 extensions | `ipv6_hop`, `ipv6_routing`, `ipv6_fragment`, `ipv6_destination` | Extension-chain inspection; insertion of empty Hop-by-Hop and Destination Options headers and supported removal operations |
| Transport | `tcp`, `udp` | Header inspection, TCP options, selected builders and field edits, transport checksums, and application dispatch |
| Application | `dns`, `bootp`, `dhcp`, `dhcpv6` | DNS message inspection and construction, BOOTP and DHCP message handling, selected DHCP encoding, and preservation of unknown option bytes where supported |
| Wi-Fi radio metadata | `radiotap` | **Decode only:** aligned RadioTap v0 fields, extended presence maps, timestamps, rate, frequency, derived channel, signal, noise, antenna, FCS flags and advertised trailer |
| IEEE 802.11 | `dot11`, `dot11qos`, `dot11beacon`, `dot11proberesp`, `dot11elt` | **Decode only:** selected control and data headers, three or four addresses, QoS and optional HT control, beacons, probe requests and responses, and repeated information elements |
| Wi-Fi association | `dot11assocreq`, `dot11assocresp`, `dot11reassocreq`, `dot11reassocresp` | **Decode only:** capabilities, listen interval, current AP, status and association ID where applicable |

Wi-Fi support is partial. Protected payloads remain opaque. Extracting a frame check sequence does not verify it. See the [offline Wi-Fi walkthrough](RSCAPY_HANDBOOK.md#inspect-wi-fi-offline).

## CLI command index

Run `rscapy` followed by a command. The CLI, shell, workbench, and Rhai runtime have different command sets.

| Task | CLI commands |
| --- | --- |
| Help and discovery | `help`, `version`, `protocol-list`, `protocol-info NAME`, `analysis-help`, `builder-help`, `advanced-help`, `unified-help` |
| Interactive tools and scripts | `shell`, `tui`, `workbench`, `workbench-command`, `script-eval` |
| Draw diagrams and export layouts | `graph-packet`, `graph-pcap`, `chart-pcap`, `pdfdump`, `psdump` |
| Inspect and browse | `inspect`, `inspect-unified`, `inspect-json`, `inspect-pcap`, `browse`, `field`, `decode-options`, `inspect-ipv6-ext` |
| Build | `build-ethernet`, `build-vlan`, `build-ipv4-udp`, `build-ipv4-tcp`, `build-ipv6-udp`, `build-dns` |
| Edit and compare | `packet-edit`, `packet-set`, `packet-compare`, `packet-insert-layer`, `packet-remove-layer`, `ipv6-ext-add`, `ipv6-ext-remove` |
| Repair and resolve | `packet-normalize`, `packet-resolve` |

## Scripting API index

The following names come from RScapy's local API registry. They include properties and methods as well as functions. The counts are **not** a percentage of upstream Scapy compatibility. See the [generated command reference](development/COMMANDS.md) for signatures, effects, and availability. Use `api_counts()`, `help("name")`, `ls()`, or `ls(packet)` in Rhai to explore the installed build.

### Selected commands and properties

| Area | Registry names |
| --- | --- |
| Discovery and output | `api_counts`, `api_inventory`, `api_status`, `complete`, `help`, `lsc`, `print`, `protocol_info` |
| Packets and navigation | `Packet.graph`, `packet`, `packet_hex`, `PacketDraft`, `ipv4_udp`, `haslayer`, `layers`, `layer_bytes`, `payload_of`, `show`, `summary` |
| Metadata | `Packet.link_type`, `Packet.original`, `Packet.time`, `Packet.time_micros`, `Packet.wirelen` |
| Edits and history | `clone`, `copy`, `redo`, `remove_layer`, `remove_payload`, `replace`, `reset`, `set_payload`, `slice_bytes`, `undo` |
| Bytes and display | `bytes_hex`, `chexdump`, `hex_bytes`, `hexdiff`, `hexdump`, `hexstr`, `ipv4_bytes`, `ipv6_bytes`, `linehexdump`, `raw`, `repr_hex`, `to_bytes`, `to_hex` |
| Charts | `PacketList.timeline`, `PacketList.protocols`, `PacketList.histogram`, `PacketList.bandwidth` |
| Lists and captures | `PacketList.clear`, `PacketList.filter`, `PacketList.get`, `PacketList.push`, `PacketList.remove`, `PacketList.slice`, `CaptureCollection.summary` |
| I/O and responses | `get_if_list`, `send_memory`, `send_preview`, `sniff_cancel`, `sniff_status`, `ResponseSet.responses` |

### Workflows with input or platform limits

These entries support a subset of inputs, operations, interfaces, or platforms.

| Area | Registry names |
| --- | --- |
| Composition and drafts | `Ether`, `IP`, `IPv6`, `Raw`, `TCP`, `UDP`, `ARP`, `ICMP`, `DNS`, `add_layer`, `apply_draft`, `build`, `build_wire`, `insert_layer`, `packet_draft`, `replace_layer` |
| Inspection and output | `Packet.payload`, `firstlayer`, `get`, `getfieldval`, `getlayer`, `lastlayer`, `ls`, `println`, `show2`, `sprintf`, `underlayer` |
| Editing and repair | `add_payload`, `fragment6`, `add_extension`, `insert_bytes`, `normalize`, `remove_bytes`, `remove_extension`, `replace_bytes`, `resolve`, `set`, `setfieldval` |
| Visualization | `Packet.pdfdump`, `Packet.psdump`, `PacketList.plot`, `PacketList.multiplot`, `PacketList.diffplot`, `PacketList.afterglow`, `PacketList.sequence` |
| Packet lists | `PacketList`, `PacketList.conversations`, `PacketList.getlayer`, `PacketList.hexdump`, `PacketList.nsummary`, `PacketList.show` |
| Capture files | `CaptureCollection.get`, `CaptureCollection.replace`, `PcapReader`, `PcapWriter`, `rdpcap`, `wrpcap`, `wrpcapng` |
| Interfaces and I/O | `AsyncSniffer`, `get_if_addr`, `get_if_hwaddr`, `send`, `sendp`, `send_async`, `sendp_async`, `send_status`, `sniff`, `sniff_collect`, `sniff_start` |
| Offline responses | `answers`, `sr1_memory`, `sr_memory`, `sr`, `sr1`, `srp`, `srp1`, `srloop`, `srploop` |
| Offline Ethernet and viewing | `sendpfast`, `bridge_and_sniff`, `wireshark` (Linux, explicit host permission) |

The [development command guide](RSCAPY_COMMANDS.md#offline-exchanges-and-replay) shows how to pair requests with supplied replies and build a replay timeline. These commands operate on supplied data. Live request/response, interface bridging and wire-speed replay are outside their scope.

Only callable functionality is intended for public help and completion. The tables above are a reference overview; consult the installed build for exact signatures and current availability. Internal registry totals may include non-callable development entries. A registered protocol decoder does not imply a corresponding scripting constructor.

## Rust SDK and extensions

When the registry lists 1.2.0, run `cargo add rscapy-sdk@=1.2.0` in your Rust project to add the [Rust SDK](https://crates.io/crates/rscapy-sdk). The library keeps the import `use rscapy::prelude::*;`. The `rscapy` package is the application, not the SDK. See the [SDK guide](development/SDK_RELEASE_GUIDE.md) for registry and local dependency options. The minimal SDK does not require the terminal UI, live capture, or scripting. Run both examples from this checkout:

```sh
cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet
cargo run --locked -p rscapy-sdk --no-default-features --example custom_protocol
```

| Cargo feature | Adds |
| --- | --- |
| `default-features = false` | Minimal offline packet model, catalog, fields, drafts, inspection, and encoding |
| `network-io` | Network backend interfaces, memory transport, and native I/O |
| `pcap` | Capture files, collections, and capture jobs |
| `sessions` | Flow, fragment, and session utilities |
| `scripting` | Rhai integration; also enables `network-io` |

All four named features are enabled by default. Enabling a feature does not grant network permissions.

### Framework capabilities

- **Shared configuration:** `Framework::new` validates and shares an immutable catalog. `Framework::run` selects it for synchronous operations, supports nested scopes, and restores the previous configuration on return or panic. `ScriptEngine::with_framework` selects a configuration per engine. `FrameworkWorkerExt::spawn_worker` hands a snapshot to a cancellable worker. Scopes do not follow arbitrary threads, futures, or independent CLI processes.
- **[Core extension contract 1](architecture/PROTOCOL_CONTRACT.md):** validate metadata with `ProtocolMetadata::validate()`. Use `Catalog::try_register`, `try_decode`, and `try_encode` for typed SDK errors. Existing string-returning methods remain available. Nested budget violations now report the configured limit and attempted count.
- **[Atomic extensions and profiles](development/PROTOCOL_DEVELOPMENT.md#atomic-extensions-and-profiles):** install a fixed layout or custom codec with its mappings. Run `rscapy protocol-info udp` or `rscapy --profile local.tsv protocol-info local_udp` to inspect the active catalog.
- **Protocol extensions:** implement `Protocol` and register it with `Catalog`. Define metadata, field schemas and constraints, decoding and encoding, optional context-aware methods, field spans, layer explanations, and trailer lengths. Register aliases and capture link types without replacing reserved names or standard mappings.
- **Bindings:** checked layer selectors, UDP source/destination port bindings, and separate TCP segment bindings. Automatic drafts infer an unambiguous selector on a working copy. Conflicts and ambiguous choices return errors; manual builds skip inference.
- **Dependency rules:** `Catalog::register_dependencies` attaches an unsigned field graph to a protocol. Automatic encoding resolves same-layer dependencies using encoded child bytes, preserves explicit numeric targets, and detects cycles, missing inputs, and overflow. Manual and raw policies bypass graph evaluation. This is not universal cross-layer repair.
- **Resource controls:** checked pipelines, strict and permissive decoding, cumulative field and collection budgets, nesting limits, packet and payload size limits, bounded capture collections, script execution limits, and cancellable workers with polling and waiting.
- **Developer tools:** [offline SDK example](../crates/rscapy/examples/offline_packet.rs), [custom protocol example](../crates/rscapy/examples/custom_protocol.rs), [Rust protocol scaffolding](../xtask/src/main.rs) (`cargo xtask new-protocol example`), and a [command inventory generator](../crates/rscapy-script/examples/command_inventory.rs). The development tools and packet runtime do not require Python.

The extension contract is still under review. `rscapy-protocols` and `rscapy-contrib` are extension locations, not complete protocol collections. There is no automatic global plugin loader or general asynchronous scripting runtime.

## Development and documentation

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo doc --locked -p rscapy-sdk --all-features --no-deps
```

| Reference | What to read |
| --- | --- |
| Getting started | [Handbook](RSCAPY_HANDBOOK.md) · [User guide](USER_GUIDE.md) · [Keyboard shortcuts](KEYBOARD_SHORTCUTS.md) |
| Coverage | [Feature inventory](development/FEATURES.md) · [Command reference](development/COMMANDS.md) · [Scapy compatibility](development/SCAPY_COMPATIBILITY.md) |
| SDK and protocols | [SDK guide](development/SDK_RELEASE_GUIDE.md) · [Protocol development](development/PROTOCOL_DEVELOPMENT.md) · [Protocol foundation](architecture/PROTOCOL_FOUNDATION.md) · [Unified engine](architecture/UNIFIED_PROTOCOL_ENGINE.md) |
| Packet internals | [Manipulation](architecture/PACKET_MANIPULATION.md) · [Lifecycle](architecture/PACKET_LIFECYCLE.md) · [Layer engine](architecture/LAYER_ENGINE.md) · [Dependencies](architecture/DEPENDENCY_ENGINE.md) · [Core completion](architecture/CORE_COMPLETION.md) |
| Interfaces and analysis | [Workbench](architecture/INTERACTIVE_WORKBENCH.md) · [Shell](architecture/RSCAPY_SHELL_SPEC.md) · [Continuous capture](architecture/CONTINUOUS_CAPTURE.md) · [TCP sessions](architecture/TCP_SESSION_ENGINE.md) · [IPv6 extensions](architecture/IPV6_EXTENSIONS.md) · [Application protocols](architecture/APPLICATION_PROTOCOLS.md) |
| Framework validation | [Offline benchmarks](development/BENCHMARKS.md) · [Independent consumer check](../xtask/src/main.rs) · [Document history checks](../crates/rscapy/tests/document_properties.rs) |
| Releases | [Release scope](development/RELEASE_SCOPE.md) · [Road to stable 1.0](development/V1_RELEASE_PLAN.md) · [Stable release gates](development/STABLE_RELEASE_GATES.md) · [Changelog](CHANGELOG.md) |
| Project policies | [Feedback policy](CONTRIBUTING.md) · [Security](SECURITY.md) · [CI workflow](../.github/workflows/rscapy-ci.yml) |

## Current limitations and release readiness

- Protocol registration is not equivalent to full construction, editing or transmission support. Wi-Fi support is decode-only and protected payloads remain opaque.
- Live request-response, complete stream reconstruction and general asynchronous scripting are not yet available.
- Offline capture collections and chart inputs have explicit resource limits; the continuous recorder has a separate storage model.
- Raw edits do not guarantee automatic repair of every dependent field.
- **Experimental dissection:** press **Alt+D** to explore [linked fields, hex and ASCII](VISUALIZATION.md#graphical-packet-dissection). SVG and PNG exports include captured bytes, unlike metadata-only PDF/PS layouts. Use synthetic data for shared examples. Manual UI and malformed live-capture acceptance remain pending.
- Interactive and live capture acceptance, dependency and release-security review, full fuzzing and stable API review remain necessary before production readiness or public package distribution.

## Independent development

RScapy is independently developed and maintained by DraumVisker. Bug reports, feature suggestions, and responsible security disclosures are welcome.

See [how to report a bug or suggest a feature](CONTRIBUTING.md). For vulnerabilities, follow the [private reporting process](SECURITY.md#reporting-vulnerabilities).

## License

RScapy is available under either the [MIT License](../LICENSE-MIT) or the [Apache License 2.0](../LICENSE-APACHE), at your option.
