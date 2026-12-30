# RScapy workspace feature inventory

RScapy uses native Rust and Rhai, not Python. This release supports selected Scapy-style workflows, not Python source compatibility or full Scapy parity.

**Implemented** refers to the documented RScapy contract, not equivalence to every Scapy argument, protocol or environment. The [runtime contract suite](../../crates/rscapy-script/tests/implemented_contracts.rs) checks each implemented name against synthetic inputs or local queries. **Callable** means an entry point exists on the named interface. **Partial** means only the stated cases are available. See the [generated registry report](COMMANDS.md) for individual entries and statuses. Planned entries are not callable, and registry counts do not measure compatibility.

## Protocols and packet inspection

- **Callable:** The unified registry covers Ethernet, VLAN, ARP, RARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, DNS, BOOTP, DHCP, DHCPv6 and four IPv6 extension headers: Hop-by-Hop Options, Routing, Fragment and Destination Options. Inspection includes IPv4 and TCP options, DNS message details, field byte ranges, summaries, layer trees, diagnostics and hex dumps.
- **Callable:** Rust and Rhai expose layer lookup by name, position or occurrence, typed field reads and aliases, payload and parent navigation, and a `Raw` view of trailing payload. Layer snapshots are detached, not mutable references. `show2()` previews standard encoding without committing changes; `sprintf()` supports a bounded formatting subset.
- **Passive Wi-Fi (unreleased, partial, decode only):** The unified registry grows from 24 entries in 1.2.0 to 28. The four new codecs are `dot11assocreq`, `dot11assocresp`, `dot11reassocreq` and `dot11reassocresp`.
  - Link type 105 starts at `dot11`; 127 starts at `radiotap`. Selected radio fields include timestamps, rate, frequency, derived channel, signal, noise, antenna and FCS flags. Inspection locates the advertised FCS trailer separately from the radio header.
  - Selected control and data headers, `dot11qos`, `dot11beacon`, `dot11proberesp` and repeated `dot11elt` layers are supported. Probe requests lead directly to information elements. Unknown element contents and protected payloads remain opaque. No Wi-Fi encoding, decryption or FCS verification. See the [offline examples and synthetic comparison](../RSCAPY_HANDBOOK.md#inspect-wi-fi-offline).
- **Partial:** Registration does not imply a complete codec, builder or writable field set. Aliases do not rename stored fields. RScapy 1.2.0 accepts selected aliases and layer names in checked edits.

The [registry suite](../../crates/rscapy-packet/tests/protocol_foundation_tests.rs) checks minimum headers, truncation, field limits and the declared encoding capability of all 28 entries. Additional offline cases cover the following boundaries. These fixtures exercise selected protocol behavior; they do not establish full standards compliance.

| Registered layers | Additional evidence and limits |
|---|---|
| `ethernet`, `vlan`, `arp`, `rarp` | [Link-layer tests](../../crates/rscapy-packet/tests/standard_tests.rs) cover stacked tags, unknown payloads, variable addresses, padding and malformed RARP. |
| `ipv4`, `ipv6` | [Editing tests](../../crates/rscapy-packet/tests/core_completion_tests.rs) cover datagram boundaries, length and checksum repair, and trailing capture bytes. |
| `ipv6_hop`, `ipv6_destination`, `ipv6_routing`, `ipv6_fragment` | [Extension tests](../../crates/rscapy-packet/tests/ipv6_extension_tests.rs) cover order, unknown options, fragments and declared lengths. Jumbograms are unsupported. |
| `icmp`, `icmpv6` | The registry suite checks request and reply payloads, partial echo data and ICMPv4 checksum recalculation. The four-byte common header alone cannot establish that the echo identifier and sequence are present. ICMPv6 checksum evaluation needs IPv6 context. |
| `tcp`, `udp` | [Option tests](../../crates/rscapy-packet/tests/options_tests.rs) and [transport tests](../../crates/rscapy-packet/tests/transport_checksum_tests.rs) exercise option boundaries, unknown data, lengths and pseudo-header checksums. |
| `dns` | [DNS tests](../../crates/rscapy-packet/tests/dns_tests.rs) cover compressed names, section counts, truncation, resource limits and template edits. |
| `bootp`, `dhcp`, `dhcpv6` | [Application tests](../../crates/rscapy-packet/tests/application_expansion_tests.rs) cover UDP dispatch, DHCP cookies, missing End, truncated options and unsupported DHCPv6 relays. DHCPv4 option overload is unsupported. |
| `radiotap`, `dot11`, `dot11qos`, `dot11beacon`, `dot11proberesp`, `dot11elt`, `dot11assocreq`, `dot11assocresp`, `dot11reassocreq`, `dot11reassocresp` | [Wi-Fi fixtures](../../crates/rscapy-packet/tests/wifi_tests.rs) cover alignment, field offsets, opaque payloads and management frames. All ten codecs are decode-only. |

## Packet visualization

- **Layer graphs:** `Packet.graph` / `graph-packet` draw separate nodes for each decoded header and any trailing raw payload, including offsets and sizes.
- **Directed conversations (partial):** `PacketList.conversations` / `graph-pcap` group observed IPv4, IPv6, ARP, Ethernet and selected 802.11 endpoint pairs with counts, packet indices and transport ports where available. Opposite directions remain separate.
- **PacketList charts and relations:** Rhai and `chart-pcap` provide numeric plots, adjacent differences, multiple series, size histograms, protocol counts, bandwidth, timelines, bidirectional sequences and Afterglow event paths. These are bounded offline observations, not reconstructed sessions.
- **Formats:** Text and standalone SVG for all graphs and charts; DOT only for layers, conversations and Afterglow. `Packet.pdfdump` / `Packet.psdump` and the matching CLI commands write single-packet field layouts to new files, not chart conversions.
- **1.2.0 Rhai exports:** Selected charts take `start`, `stride`, `count` and `format` in an option map. `svgdump` and `pngdump` accept `"masked"`; `pdfdump` and `psdump` accept `"layers"` to omit field rows. These modes do not sanitize the source capture.
- **Dracula:** Alt+G opens a read-only panel with nine views, row selection, pan and zoom. See [visualization examples, controls and limits](../VISUALIZATION.md). The offline SDK exposes `PacketGraph` without default features.

## Construction and editing

- **Callable:** Protocol-specific builders, ordered `LayerStack` composition and editable `PacketDraft` layers. Supported encoders calculate lengths and checksums or preserve explicit values according to wire policy.
- **Callable:** Bounded byte slicing, insertion, replacement and deletion; raw layer-range edits; cloning, comparison, reset and bounded undo/redo. `PacketDocument` keeps original bytes and capture metadata separate from the current revision.
- **Partial:** Stack composition covers selected Ethernet, IPv4/IPv6, TCP/UDP and raw payload combinations. RScapy 1.2.0 also constructs Ethernet/IPv4 ARP, ICMPv4 echo and single-question DNS queries. Structured edits include selected IP fields, transport ports and TCP sequence, acknowledgment and window values. IPv6 insertion supports empty Hop-by-Hop and Destination Options headers. Supported extension edits repair links, lengths and checksums.
- **DNS templates:** Strict catalog and draft encoding validates the resulting message and rejects changes to the four section counts: editing a count does not rebuild questions or records. ID and flags remain editable, and compressed records retain their original bytes. `WirePolicy::manual()` uses permissive validation and can emit inconsistent counts. The validation setting, not the wire mode alone, controls this check.
- **Direct codec limits:** DNS decoding checks the total declared questions and resource records across all four sections against `max_collection_items` before parsing. The parser also caps this total at 1,024. Catalog decoding separately counts nested members. DHCPv4 encoding checks both supplied and emitted options against the limit, including a generated message type (option 53) in the emitted count. Pad and End bytes do not count as options.
- **DHCPv4 message type:** New field maps accept either `message_type` or a single option 53 containing one nonzero byte. If both are explicit they must agree. With neither supplied the default is 1. On a decoded template the encoder compares both values with the original byte and uses a single changed value. Two conflicting changes fail. Fixed-header or message-type edits keep the original padding, unknown options and bytes after End. Other option edits can rebuild the list.
- **Framework extensions:** Metadata checks reject incompatible typed edits before commit. `Catalog::bind_layer` supports checked field dispatch and unambiguous automatic draft selectors. `Catalog::register_dependencies` attaches unsigned field computations to automatic encoding, using encoded child bytes and preserving explicit numeric targets. See [extension contracts](PROTOCOL_DEVELOPMENT.md#registering-an-extension-graph).
- **Partial:** IP normalization is protocol-specific. Neither dependency graphs nor the IPv4/UDP adapter provide universal repair for arbitrary stacks or raw edits.

## Scripting and terminal interfaces

- **Development build:** [Offline exchanges and replay](../RSCAPY_COMMANDS.md#offline-exchanges-and-replay) accept explicit reply sources, produce paired results, and support virtual Ethernet timing and bridge callbacks. A separate [Wireshark grant](../RSCAPY_COMMANDS.md#viewing-trusted-inputs-in-wireshark) allows an unprivileged Linux host to display one checked capture.
- **1.2.0 views:** `rscapy --scapy-views` (Dracula) and `rscapy script-eval --scapy-views SCRIPT` opt into [selected Rhai defaults](SCAPY_COMPATIBILITY.md#opt-in-script-views). Native views remain the default.
- **1.2.0 native workflows:** Constructor option maps, checked named edits, stepped list slices, filtered layer projections and report callbacks. Explicit `offline` replay accepts supplied packets and collections. `answers`, `sr_memory` and `sr1_memory` cover selected UDP, TCP and ICMPv4/ICMPv6 echo exchanges in memory.
- **1.2.0:** [Offline command extensions](SCAPY_COMPATIBILITY.md#offline-command-examples) include local selectors, bounded IPv4 processing, protocol layouts, hex import, Fletcher-16, byte mutations and PEM conversion. `lsc()` includes descriptions; use `help(name)` for the supported signatures.

- **Rhai:** Resource-limited evaluation, API discovery and help, packet and byte operations, `/` composition, drafts and capture access. `PacketList` holds up to 32 independent packet copies with iteration, indexing, slicing, filtering, layer projection and text reports. Background capture does not provide general asynchronous scripting.
- **CLI:** Protocol listing, packet and PCAP inspection, capture browsing, field highlighting, JSON reports, selected builders, editing, comparison, normalization, dependency resolution, script evaluation and workbench commands.
- **Dracula workspace (no arguments):** Multiline editor, syntax highlighting, completion, command search, console, history, help, packet selection, expandable protocol tree, layer-aware hex view, resizable panels and independent scrolling.
- **Other interfaces:** `tui` opens a separate terminal UI. `workbench` focuses on offline packet inspection and editing with history. `shell` provides named byte buffers, editing, checksums, command history and session save/restore. These interfaces do not expose identical commands.

## Capture and network I/O

- **Offline:** Read and write PCAP and PCAPNG, inspect records, replace bytes and retain capture timestamps, wire lengths and link types. `CaptureCollection` accepts regular files up to 64 MiB and holds at most 32 records. A full read rejects excess records; an explicit prefix read selects 1–32. Both collection writers support one file link type per export. Custom roots are opt-in via the SDK's `write_pcap_with_links` / `write_pcapng_with_links` or the active Rhai catalog.
- **PCAPNG collection metadata (development):** Keep the input file stable while reading. The collection tracks interface IDs separately from the public `CaptureRecord` and preserves them through prefix reads, clones and byte replacements. Sections merge in interface declaration order. Exports recreate descriptors through the highest referenced ID (maximum 255), with snaplen 65535 and no interface options. Newly appended records use interface 0. Classic collection export rejects nonzero IDs. Standalone records, packet lists and streaming reads do not carry that mapping.
- **Time precision:** Collections and packet documents store microseconds. The separate `rscapy_pcap::writer::convert_to_pcap` file converter uses libpcap's nanosecond API (libpcap 1.5 or later) and writes classic nanosecond PCAP even for microsecond input. Conversion to this format discards PCAPNG interface and option metadata. Keep the source archive.
- **Live capture:** Bounded synchronous capture and background jobs with polling, cancellation and collection. The dashboard adds interface and BPF filter selection, continuous PCAPNG recording, packet preview, received/saved counters and drop statistics where available. The bounded display cache is separate from the archive; truncated frames are retained.
- **Partial:** Interface discovery, transmission preview and memory transport are available alongside native Ethernet and Linux IPv4 transmission. Live operations depend on backend support and OS privileges; the interactive runtime requires one-shot permission. Response matching is offline only.

## Sessions and reassembly

- **1.2.0:** Bounded IPv4 fragmentation and reassembly handle copy-flagged options. Rhai preserves recognized Ethernet/VLAN prefixes and separates groups by exact prefix. The Rust `sessions` API takes bare datagrams. Reassembly keeps the offset-zero fragment's DSCP and propagates Congestion Experienced (CE) across ECN-capable fragments before computing the header checksum. Without CE it keeps the offset-zero ECN bits. Groups mixing Not-ECT with ECN-capable fragments remain unresolved, as do incomplete or conflicting groups. Malformed headers can fail the batch.
- **Callable in Rust:** Flow statistics, bounded fragment buffers, bidirectional TCP flow tracking, sequence ordering, retransmission and overlap checks, FIN/RST observation, expiry and length-prefixed message framing.
- **Unsupported:** A full TCP endpoint state machine and automatic capture-wide session reconstruction.

## Rust SDK and extensions

- **Standalone:** The `rscapy-sdk` package, its `rscapy` facade and prelude support offline packet work without the TUI or default features. Defaults are `network-io`, `pcap`, `sessions` and `scripting`; `scripting` enables `network-io`.
- **Extension points:** Implement `Protocol`, register it with a `Catalog`, define field schemas, constraints, metadata and spans, and configure layer or UDP port bindings. Separate `TcpBindings` can promote complete segments, not arbitrary streams. The SDK also exposes checked pipelines, resource limits, capture and transmission backend traits, and cancellable workers. `FrameworkWorkerExt::spawn_worker` passes a selected configuration to a task without changing the parent thread.
- **Partial:** `rscapy-protocols` and `rscapy-contrib` are extension locations, not complete protocol collections. These extension locations are outside the stable contract.
