

# Changelog

All notable changes to RScapy are documented here.

## Unreleased

- Keep PCAPNG interface numbers when filtering, replaying or cancelling offline captures. The SDK's `CaptureCollection::push_from` copies a record with its interface number.
- Preserve the previous configuration backup and primary file formatting on unchanged explicit saves.
- Pair supplied requests and replies with `sr` and `srp`, select the first reply with `sr1` and `srp1`, and process bounded rounds with `srloop` and `srploop`. Ethernet matching now includes IPv4 ARP. Existing positional forms remain available.
- Export a virtual Ethernet replay timeline with `sendpfast` and inspect original, transformed and dropped frames with `bridge_and_sniff`. Both workflows run in memory.
- Add one-shot Linux Wireshark viewing for in-memory packets and captures. The CLI accepts separate grants for packets and exact file paths. `CaptureCollection::write_pcapng_to` also supports caller-owned writers.
- Handle closed output pipes in noninteractive CLI commands. Reports piped to tools such as `head` finish quietly, while other write errors return a failure status.
- Preserve per-packet interface IDs in single-link PCAPNG collection exports. Classic collection export now rejects nonzero IDs. The separate `convert_to_pcap` converter writes nanosecond timestamps.
- Honor edits to either DHCPv4 `message_type` or option 53, preserve the original option layout for message-type edits, and reject ambiguous or malformed values.
- Request distinct Ctrl+digit events in compatible Unix terminals and restore the keyboard mode on exit. Long dissection labels now show both ends of the name in SVG and PNG.

- Preserve IPv4 congestion marks during reassembly and leave mixed Not-ECT/ECN groups unresolved. Enforce collection limits on declared DNS items and generated DHCPv4 options.
- Resolve mixed-case fields in packet plots and distinguish nearby values on SVG axes, including large integer counters.
- Page through Dracula byte comparisons without skipping changes after a resize. Completing a name in the middle of an identifier no longer duplicates its suffix.

- Preserve trailing capture bytes when editing fixed-width IPv4 and IPv6 fields. Reject edits when the datagram is incomplete or its boundary is unknown.
- Keep the previous configuration backup when resetting settings or switching profiles with autosave. Repeating an unchanged command no longer rotates the backup.
- Reject inconsistent DNS section counts during strict template encoding. Valid ID and flag edits preserve compressed records.

- Enforce decoded field limits across the standard registry, including ordered Wi-Fi QoS. Report field spans for IPv6 extension headers. Size ARP addresses from their declared widths and preserve DHCPv4 option padding when editing fixed header fields.

- Export a graph or packet dissection from Dracula with **x**. Choose a format and a new path; successful saves show the absolute path. Dissection exports now separate byte ranges from the full hex and ASCII dump.
- Add shared configuration, named profiles, Dracula settings and read-only wireless inventory. Passive monitor capture is experimental and has not been hardware-qualified.
- Extend decode-only Wi-Fi management and Radiotap inspection. See the [keyboard guide](KEYBOARD_SHORTCUTS.md) for workspace controls.

## 1.2.0

See the [SDK guide](development/SDK_RELEASE_GUIDE.md#publication) for the nine 1.2.0 packages and four unchanged 1.0.0 dependencies.

- Add optional F11 Vim-style editing in Dracula, index package guides and benchmarks in the Wiki, and expand pre-I/O capture boundary tests. Live networking remains experimental.

- Add scoped layer loaders, seedable default-field sampling, in-memory response and Ethernet list workflows, and a host-authorized Linux capture viewer. See [limits and examples](RSCAPY_COMMANDS.md#offline-rhai-workflows).
- Add checked Rhai `ARP`, `ICMP` and `DNS` constructors, structured `add_payload`, offline `fragment6`, and incremental `PcapReader` and `PcapWriter`. The SDK’s `LayerSpec` retains its six variants, so exhaustive matches need no changes. Extended composition uses a separate `rscapy_packet::standard::composition::extended::LayerSpec`.
- Add a [reproducible offline SDK, Rhai and Scapy comparison](development/BENCHMARKS.md#scapy-comparison). Keep empty capture means undefined and avoid the Rust 1.101 strict Clippy diagnostic.

- Add cancellable background replay with bounded intervals, direct offline `sniff` overloads and explicit memory-only `send`, `sendp`, `send_async` and `sendp_async` for packets and layer stacks. Reject truncated captures on transmission. Live operations still require authorization and separate platform testing.

- Add opt-in `rscapy --scapy-views` and `rscapy script-eval --scapy-views SCRIPT` defaults for selected Rhai packet and byte views. Native defaults remain available; the registry still contains 24 protocols.
- Extend native offline workflows with layer option maps, named field edits, stepped packet-list slices, report callbacks, capture replay and in-memory answer matching. Add chart selection, masked SVG/PNG exports and layers-only PDF/PostScript layouts.
- Add offline Rhai helpers for protocol discovery, local layer selectors, checksums, byte operations, PEM conversion and bounded IPv4 processing. See [supported forms and limits](development/SCAPY_COMPATIBILITY.md#offline-command-examples).
- Native `lsc()` now includes descriptions after callable signatures. `hexstr` and `hexdiff` also accept blobs.
- Expose `fragment_ipv4` and `reassemble_ipv4` under the Rust SDK's `session::fragmentation` module with the `sessions` feature. Preserve IPv4 options on the first fragment and copy only flagged options to later fragments. Rhai also handles recognized Ethernet/VLAN prefixes and keeps conflicting groups unresolved.

## 1.1.0 - 2026-12-23

- Add offline [RARP](RSCAPY_HANDBOOK.md#inspect-rarp-offline) construction and decoding for Ethernet II and VLAN, including variable address fields, inspection spans and hardware-address conversation endpoints.
- Register the `rarp` protocol in the SDK, application and interactive workspaces. Existing ARP construction and EtherType handling are unchanged.

## 1.0.0 - 2026-12-22

### Added

- Public SDK release contract tests.
- Standalone offline SDK example.
- Versioned internal dependencies.
- Bounded malformed-input parser regression tests.
- Release verification and distribution artifacts.
- Security and contribution documentation.
- Interactive dissection with linked field, hex and ASCII selection, supported field edits, undo/redo and explicit application to a workspace copy.
- Independent SDK extension tests and registry-wide checks for help and completion.
- Offline editing and SVG benchmarks, recorder backpressure and recovery checks, and deterministic packet and capture mutations.
- Offline cookbook and generated Wiki navigation. Generation does not publish pages.

### Fixed

- `inspect-pcap` exits cleanly when a downstream reader closes the pipe early. Other output errors still fail the command.

### Changed

- PNG dissection export now uses resvg 0.51 with HarfRust and Skrifa instead of the unmaintained rustybuzz and ttf-parser crates. Labels still use system fonts, so glyphs and spacing can vary by host.

### Release status

- First stable release for the [documented offline subset](development/RELEASE_SCOPE.md). Distribution is through GitHub source and Linux x86-64 archives, not crates.io.
- Live capture and raw transmission remain experimental. Live request-response is not implemented. This release is not intended for production-critical monitoring or enforcement.
- Earlier loopback tests do not qualify the final binary. Broader malformed-input fuzzing and manual terminal acceptance remain open.

## 0.9.0-beta.1 - Unreleased

### Added

- Public SDK release contract tests.
- Standalone offline packet construction example.
- Versioned internal workspace dependencies.
- Package descriptions and repository metadata.
- Contribution and vulnerability reporting policies.
- Release verification and feature matrix.

### Status

- Publication remains disabled.
- License selection remains pending approval.
- Live request-response remains planned.
- The public SDK is not yet a stable 1.0 contract.

## 0.7.0-alpha.10

### Added

- Background capture worker and cancellation.
- Interactive capture packet selection.
- Expandable protocol inspection.
- Protocol-aware hexadecimal colors.
- Searchable workspace command palette.
- Selectable API completion.
- Keyboard-controlled panel resizing.

## 0.7.0-alpha.9

### Added

- Bounded generic byte manipulation.
- Typed public field access.
- Layer snapshots and extraction.
- Supported IPv6 extension manipulation.
- Transactional packet drafts.
- Generic registered-layer construction.
- Supported dependency repair.
- Packet document undo integration.

## 0.7.0-alpha.8

### Added

- PCAP and PCAPNG collection support.
- Bounded capture framework.
- Professional Dracula terminal interface.

## Earlier alpha releases

- Native protocol registry.
- Packet construction and manipulation.
- Protocol metadata and inspection.
- Session and network backend foundations.

## RC1 Continuous Capture Update

- Disk-first continuous PCAPNG capture.
- Live capture dashboard.
- Interface selection and BPF configuration.
- Foreground and background operation.
- Capture retention and storage counters.
- Truncated frame preservation.
- Raw frame preview.
- MIT OR Apache-2.0 dual license.
- Capture documentation.
- Archive retention regression tests.
