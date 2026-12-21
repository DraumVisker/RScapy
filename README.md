# RScapy

RScapy is a native Rust framework for building, inspecting, editing, and comparing packets. Use it as a Rust library, run Rhai scripts, or work interactively in the Dracula terminal workspace. You can inspect a capture, edit a packet, undo the change, and compare the bytes without opening a network interface.

**`1.0.0-rc.1` · Release candidate · 23 protocol entries · 149 API entries**

RScapy ports selected Scapy workflows, not the Python runtime. It does not execute Python Scapy scripts or promise complete Scapy compatibility. The public API is still subject to change, and Cargo publication is disabled.

[Quick start](#quick-start) · [Features](#features) · [Protocols](#protocols) · [CLI](#cli-command-index) · [API index](#scripting-api-index) · [Rust SDK](#rust-sdk-and-extensions) · [Handbook](docs/RSCAPY_HANDBOOK.md)

## Quick start

Use a current stable Rust toolchain with Rust 2024 support. The full application requires libpcap. On Debian or Ubuntu, install `build-essential`, `pkg-config`, and `libpcap-dev`. Run these commands from the repository root:

```sh
cargo build --locked --release -p rscapy-cli
./target/release/rscapy --version
./target/release/rscapy protocol-list
./target/release/rscapy inspect-pcap fixtures/pcap/analysis-arp.pcap
```

The included capture contains a 42-byte Ethernet/ARP record. These examples need no live network permissions. Inside the checkout, `cargo rscapy` is a development shortcut for running the CLI.

### Choose an interface

| Start with | What it opens |
| --- | --- |
| `cargo rscapy` | **Dracula workspace** — multiline Rhai editor, console, history, help, packet inspector, hex viewer, and capture dashboard |
| `cargo rscapy workbench` | **Packet workbench** — offline inspection, editing, normalization, comparison, and history |
| `cargo rscapy shell` | **Interactive shell** — named byte buffers, checksums, byte edits, and saved sessions |
| `cargo rscapy tui` | **Alternate terminal UI** — separate from the default Dracula workspace |
| `cargo rscapy script-eval 'api_counts()'` | **One-shot Rhai evaluation** — run a script and print the result |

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
cargo rscapy script-eval 'let cap = rdpcap("fixtures/pcap/analysis-arp.pcap", 1); PacketList(cap).nsummary()'
```

## Features

### Packet and conversation graphs

Use `pkt.graph()` to see layer order, byte offsets, and sizes. Use `PacketList(cap).conversations()` to see who sent packets to whom. Repeated flows share an arrow; reverse traffic has its own arrow. Packet numbers are zero-based. The diagram shows observed traffic, not proof of a request/response relationship.

![RScapy conversation diagram showing four example packets between three endpoints](assets/conversations.svg)

```sh
cargo rscapy graph-pcap fixtures/pcap/analysis-arp.pcap svg > conversations.svg
cargo rscapy graph-packet ipv4 450000210001000040110000c0000201c0000202c0002328000d000048656c6c6f svg > packet.svg
```

Open the SVG files in a browser. Omit `svg` for terminal output or use `dot` for Graphviz. No external renderer is required for SVG. See [graph examples and limits](docs/RSCAPY_HANDBOOK.md#draw-packet-and-conversation-graphs).

### Charts, session diagrams, and printable layouts

- Compare lengths or numeric fields with `plot()`, `multiplot()`, and `diffplot()`. Missing fields leave gaps.
- Explore packet order with `timeline()`, group both directions of observed sessions with `sequence()`, or trace source → event → destination with `afterglow()`. These views do not reconstruct streams.
- Count packets by protocol with `protocols()`, group sizes with `histogram()`, and measure bytes and packets per second with `bandwidth()`.
- Export a packet's field names, offsets, and widths with `pdfdump()` or `psdump()`. Neither writes field values nor replaces an existing file.
- In Dracula, run a script defining `packets` or `capture`, then press **Alt+G**. Use **Tab** to switch views, arrows to select and pan, **+ / -** to zoom, and **Esc** to return.

```sh
cargo rscapy chart-pcap fixtures/pcap/analysis-arp.pcap timeline text - 1
cargo rscapy chart-pcap fixtures/pcap/analysis-arp.pcap protocols svg > protocols.svg
cargo rscapy pdfdump udp 1388232800080000 udp.pdf
```

![Packet lengths and UDP lengths for ten synthetic packets](assets/multiplot.svg)

List views accept up to 32 packets and 128 headers. See the [visualization guide](docs/VISUALIZATION.md) for all formats, controls, limits, and runnable scripts.

### Packet construction, editing, and history

- **Construction:** protocol-specific builders, typed `Fields`, ordered `LayerStack` composition, Scapy-style `/` stacking, raw payloads, and editable `PacketDraft` objects. Composition supports selected Ethernet, IPv4/IPv6, TCP/UDP, and payload combinations.
- **Draft operations:** import complete wire packets, add, insert, replace, or remove layers, set or remove payloads, update fields, build wire bytes, and apply changes to an existing packet. Failed draft edits leave the previous state intact.
- **Typed edits:** supported IP fields, transport ports, TCP sequence and acknowledgment numbers, and window values. Metadata checks reject incompatible types, out-of-range numbers, incorrect fixed byte lengths, and edits to internal fields.
- **Byte and layer editing:** bounded slicing, insertion, replacement, deletion, layer extraction, and raw layer-range insertion and removal. Raw edits do not automatically repair every dependent field.
- **Packet lifecycle:** independent copies, original-byte snapshots, creation and capture timestamps, wire length, link type, modification tracking, bounded undo/redo, reset, byte comparison, and hex differences.
- **Serialization:** automatic, manual, and raw wire modes; validation policies; supported length and checksum calculation; explicit wire values; and IP normalization. Supported IPv6 extension edits repair Next Header links, payload lengths, and transport checksums.

### Dissection and analysis

- **Layer navigation:** lookup by name, index, or occurrence; first and last layers; payload and parent navigation; detached layer snapshots; a virtual `Raw` view of trailing bytes; and read-only Scapy field aliases.
- **Inspection:** typed field reads, field descriptions, bit and byte spans, selected-field highlighting, absolute offsets, layer trees, summaries, detailed views, annotated hex dumps, and JSON reports.
- **Diagnostics:** structural findings, severity levels, offsets, suggested checks, checksum warnings, declared packet boundaries, capture truncation, trailing bytes, and option parsing.
- **Display helpers:** `show2()` previews standard encoding without committing changes. `sprintf()` supports a bounded formatting subset. Hex utilities convert, compare, and display packet bytes, blobs, and supported stacks.
- **Packet collections:** `PacketList` supports arrays and capture imports, independent copies, iteration, positive and negative indexing, slicing, filtering, layer projection, insertion at the end, removal, clearing, numbered summaries, detailed reports, and hex dumps. The limit is 32 packets per list.

### Offline capture files

- Read and write PCAP and PCAPNG, browse records, inspect individual packets, replace compatible record bytes, and export through atomic file writes.
- Retain capture timestamps, captured and original lengths, and link types. A decoded packet is an independent copy; replacing a capture record is explicit.
- `CaptureCollection` accepts regular files up to 64 MiB and holds at most 32 records. A full read rejects excess records. `rdpcap(path, count)` reads a prefix of 1–32 records; it does not bypass the file-size limit.
- Standard capture roots: Ethernet (`1`), raw IP (`12` or `101`), IEEE 802.11 (`105`), RadioTap (`127`), IPv4 (`228`), and IPv6 (`229`). For custom link types, pass `catalog.link_types()` to `write_pcap_with_links` or `write_pcapng_with_links`. Rhai uses the active catalog. Both collection writers require a single file link type.

### Live capture, network I/O, and response matching

- **Capture:** bounded synchronous capture, background jobs, nonblocking status polling, cooperative cancellation, and result collection.
- **Continuous dashboard:** manual interface selection, BPF filter configuration, foreground/background switching, continuous PCAPNG recording, raw previews, packet selection, structured inspection, and display pause/resume.
- **Recording:** received, saved, and truncated frame counters; kernel drop statistics where available; retention of truncated frames; and a bounded display cache separate from the archive. Hiding or pausing the display does not stop recording. **Ctrl+X** stops capture.
- **Network backends:** interface discovery, selected interface addresses, transmission preview, in-memory transport, native Ethernet transmission, and Linux IPv4 transmission. Live operations depend on platform support and OS permissions. The interactive runtime requires explicit one-shot authorization.
- **Offline responses:** UDP flow correlation, answer matching, and bounded response collections. Live request/response is not implemented.

Use live features only on networks and systems you are authorized to access. Run the application as a regular user. See the [capture guide](docs/USER_GUIDE.md) and [security policy](SECURITY.md).

### Sessions and reassembly

The Rust SDK includes flow statistics, bounded fragment buffers, bidirectional TCP flow tracking, sequence-aware reassembly, retransmission detection, overlap checks, FIN/RST observation, session expiration, and length-prefixed application message framing. `TcpBindings` can promote complete segments. These are not a full TCP endpoint state machine or automatic capture-wide session reconstruction.

### Scripting and interactive tools

| Interface | Features |
| --- | --- |
| Rhai runtime | Resource-limited evaluation, script variables, packet and byte operations, drafts, capture access, API discovery, signatures, status, help, and completion |
| Dracula editor | Multiline editing, Dracula syntax colors for keywords, constructors, strings, numbers, functions, and comments; searchable command palette; selectable completion; console and execution history |
| Dracula inspector | Capture packet selection, expandable protocol tree, layer navigation, semantic field styling, protocol-aware hex colors, selected-layer hex, and absolute offsets |
| Workspace controls | Navigation bar, visible network authorization state, keyboard focus, resizable panels, layout reset, independent scrolling, mouse wheel support, and overflow scrollbars |
| Packet workbench | Load and inspect bytes, view fields and hex, perform raw and structured edits, resolve dependencies, normalize, compare, undo, redo, reset, and review command history |
| Shell | Named buffers, variable listing and removal, copying, length, checksums, hex and ASCII views, append, patch, insert, remove, resize, XOR, completion, history, scrollback, and session save/restore |

**Workspace shortcuts:** **F4** help · **F5** execute · **F6** inspector · **F7** hex · **F8** completion · **Ctrl+P** command palette · **Ctrl+T** protocol tree · **F10** exit. See the [complete keyboard map](docs/KEYBOARD_SHORTCUTS.md).

## Protocols

The unified registry contains **23 entries**. Registration means the framework recognizes a layer, not that every field is writable or every message can be constructed. `Raw` is a payload view, not an additional registry entry.

| Family | Registered IDs | Current coverage |
| --- | --- | --- |
| Link layer | `ethernet`, `vlan`, `arp` | Ethernet II, IEEE 802.1Q VLAN tags, ARP inspection, and selected frame builders |
| Network and control | `ipv4`, `ipv6`, `icmp`, `icmpv6` | Header dissection, IPv4 options, selected construction, field edits, and checksum handling |
| IPv6 extensions | `ipv6_hop`, `ipv6_routing`, `ipv6_fragment`, `ipv6_destination` | Extension-chain inspection; insertion of empty Hop-by-Hop and Destination Options headers and supported removal operations |
| Transport | `tcp`, `udp` | Header inspection, TCP options, selected builders and field edits, transport checksums, and application dispatch |
| Application | `dns`, `bootp`, `dhcp`, `dhcpv6` | DNS message inspection and construction, BOOTP and DHCP message handling, selected DHCP encoding, and preservation of unknown option bytes where supported |
| Wi-Fi radio metadata | `radiotap` | **Decode only:** RadioTap v0, extended presence maps, alignment, selected timestamp, flag, rate, channel, and signal fields, and advertised FCS trailer separation |
| IEEE 802.11 | `dot11`, `dot11qos`, `dot11beacon`, `dot11proberesp`, `dot11elt` | **Decode only:** selected MAC and control layouts, three or four addresses, QoS and optional HT control, beacon and probe response parameters, and repeated information elements |

Wi-Fi support is partial. Protected payloads remain opaque. Extracting a frame check sequence does not verify it. See the [offline Wi-Fi walkthrough](docs/RSCAPY_HANDBOOK.md#inspect-wi-fi-offline).

## CLI command index

Run `cargo rscapy` followed by a command. The CLI, shell, workbench, and Rhai runtime have different command sets.

| Task | CLI commands |
| --- | --- |
| Help and discovery | `help`, `version`, `protocol-list`, `analysis-help`, `builder-help`, `advanced-help`, `unified-help` |
| Interactive tools and scripts | `shell`, `tui`, `workbench`, `workbench-command`, `script-eval` |
| Draw diagrams and export layouts | `graph-packet`, `graph-pcap`, `chart-pcap`, `pdfdump`, `psdump` |
| Inspect and browse | `inspect`, `inspect-unified`, `inspect-json`, `inspect-pcap`, `browse`, `field`, `decode-options`, `inspect-ipv6-ext` |
| Build | `build-ethernet`, `build-vlan`, `build-ipv4-udp`, `build-ipv4-tcp`, `build-ipv6-udp`, `build-dns` |
| Edit and compare | `packet-edit`, `packet-set`, `packet-compare`, `packet-insert-layer`, `packet-remove-layer`, `ipv6-ext-add`, `ipv6-ext-remove` |
| Repair and resolve | `packet-normalize`, `packet-resolve` |

## Scripting API index

The following names come from RScapy's local API registry. They include properties and methods as well as functions. The counts are **not** a percentage of upstream Scapy compatibility. See the [generated command reference](docs/development/COMMANDS.md) for signatures, effects, and availability. Use `api_counts()`, `help("name")`, `ls()`, or `ls(packet)` in Rhai to explore the installed build.

### Implemented — 64 entries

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

### Partial — 61 entries

These entries support a subset of inputs, operations, interfaces, or platforms.

| Area | Registry names |
| --- | --- |
| Composition and drafts | `Ether`, `IP`, `IPv6`, `Raw`, `TCP`, `UDP`, `add_layer`, `apply_draft`, `build`, `build_wire`, `insert_layer`, `packet_draft`, `replace_layer` |
| Inspection and output | `Packet.payload`, `firstlayer`, `get`, `getfieldval`, `getlayer`, `lastlayer`, `ls`, `println`, `show2`, `sprintf`, `underlayer` |
| Editing and repair | `add_extension`, `insert_bytes`, `normalize`, `remove_bytes`, `remove_extension`, `replace_bytes`, `resolve`, `set`, `setfieldval` |
| Visualization | `Packet.pdfdump`, `Packet.psdump`, `PacketList.plot`, `PacketList.multiplot`, `PacketList.diffplot`, `PacketList.afterglow`, `PacketList.sequence` |
| Packet lists | `PacketList`, `PacketList.conversations`, `PacketList.getlayer`, `PacketList.hexdump`, `PacketList.nsummary`, `PacketList.show` |
| Capture files | `CaptureCollection.get`, `CaptureCollection.replace`, `rdpcap`, `wrpcap`, `wrpcapng` |
| Interfaces and I/O | `get_if_addr`, `get_if_hwaddr`, `send`, `sendp`, `sniff`, `sniff_collect`, `sniff_start` |
| Offline responses | `answers`, `sr1_memory`, `sr_memory` |

### Planned — 24 entries, not callable

These are reserved scripting names, not working features. For example, the Rust SDK can register bindings even though the Rhai `bind_layers` entry is planned. Likewise, a registered decoder does not imply a same-named Rhai constructor.

- Constructors and payloads: `ARP`, `DNS`, `ICMP`, `add_payload`.
- Layer management: `bind_layers`, `split_layers`, `load_contrib`, `load_layer`.
- Capture and external tools: `AsyncSniffer`, `PcapReader`, `PcapWriter`, `bridge_and_sniff`, `wireshark`.
- Packet processing: `defragment`, `fragment`, `fragment6`, `fuzz`.
- Network operations: `sendpfast`, `sr`, `sr1`, `srloop`, `srp`, `srp1`, `srploop`.

## Rust SDK and extensions

Use the `rscapy` facade and `rscapy::prelude::*` from a Rust application. The minimal SDK does not require the terminal UI, live capture, or scripting. Run both examples from this checkout:

```sh
cargo run --locked -p rscapy --no-default-features --example offline_packet
cargo run --locked -p rscapy --no-default-features --example custom_protocol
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
- **Protocol extensions:** implement `Protocol` and register it with `Catalog`. Define metadata, field schemas and constraints, decoding and encoding, optional context-aware methods, field spans, layer explanations, and trailer lengths. Register aliases and capture link types without replacing reserved names or standard mappings.
- **Bindings:** checked layer selectors, UDP source/destination port bindings, and separate TCP segment bindings. Automatic drafts infer an unambiguous selector on a working copy. Conflicts and ambiguous choices return errors; manual builds skip inference.
- **Dependency rules:** `Catalog::register_dependencies` attaches an unsigned field graph to a protocol. Automatic encoding resolves same-layer dependencies using encoded child bytes, preserves explicit numeric targets, and detects cycles, missing inputs, and overflow. Manual and raw policies bypass graph evaluation. This is not universal cross-layer repair.
- **Resource controls:** checked pipelines, strict and permissive decoding, cumulative field and collection budgets, nesting limits, packet and payload size limits, bounded capture collections, script execution limits, and cancellable workers with polling and waiting.
- **Developer tools:** [offline SDK example](crates/rscapy/examples/offline_packet.rs), [custom protocol example](crates/rscapy/examples/custom_protocol.rs), [protocol scaffolding](scripts/new_protocol.py), [Scapy reference inventory](scripts/scapy_inventory.py), and a [command inventory generator](crates/rscapy-script/examples/command_inventory.rs). Python is used by development utilities, not by the packet runtime.

The extension contract is still under review. `rscapy-protocols` and `rscapy-contrib` are extension locations, not complete protocol collections. There is no automatic global plugin loader or general asynchronous scripting runtime.

## Development and documentation

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo doc --locked -p rscapy --all-features --no-deps
```

| Reference | What to read |
| --- | --- |
| Getting started | [Handbook](docs/RSCAPY_HANDBOOK.md) · [User guide](docs/USER_GUIDE.md) · [Keyboard shortcuts](docs/KEYBOARD_SHORTCUTS.md) |
| Coverage | [Feature inventory](docs/development/FEATURES.md) · [Command reference](docs/development/COMMANDS.md) · [Scapy compatibility](docs/development/SCAPY_COMPATIBILITY.md) |
| SDK and protocols | [SDK guide](docs/development/SDK_RELEASE_GUIDE.md) · [Protocol development](docs/development/PROTOCOL_DEVELOPMENT.md) · [Protocol foundation](docs/architecture/PROTOCOL_FOUNDATION.md) · [Unified engine](docs/architecture/UNIFIED_PROTOCOL_ENGINE.md) |
| Packet internals | [Manipulation](docs/architecture/PACKET_MANIPULATION.md) · [Lifecycle](docs/architecture/PACKET_LIFECYCLE.md) · [Layer engine](docs/architecture/LAYER_ENGINE.md) · [Dependencies](docs/architecture/DEPENDENCY_ENGINE.md) · [Core completion](docs/architecture/CORE_COMPLETION.md) |
| Interfaces and analysis | [Workbench](docs/architecture/INTERACTIVE_WORKBENCH.md) · [Shell](docs/architecture/RSCAPY_SHELL_SPEC.md) · [Continuous capture](docs/architecture/CONTINUOUS_CAPTURE.md) · [TCP sessions](docs/architecture/TCP_SESSION_ENGINE.md) · [IPv6 extensions](docs/architecture/IPV6_EXTENSIONS.md) · [Application protocols](docs/architecture/APPLICATION_PROTOCOLS.md) |
| Framework validation | [Offline benchmarks](docs/development/BENCHMARKS.md) · [Independent consumer check](scripts/check_downstream.py) · [Document history checks](crates/rscapy/tests/document_properties.rs) |
| Releases | [Release scope](docs/development/RELEASE_SCOPE.md) · [Road to stable 1.0](docs/development/V1_RELEASE_PLAN.md) · [Stable release gates](docs/development/STABLE_RELEASE_GATES.md) · [Changelog](CHANGELOG.md) |
| Project policies | [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [CI workflow](.github/workflows/rscapy-ci.yml) |

## License

RScapy is available under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
