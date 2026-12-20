# RScapy

A native Rust framework for packet manipulation,
construction, dissection, serialization, capture
and network protocol analysis.

## Current development status

- Version: 0.9.0-beta.1
- Development stage: Beta preparation
- Validated automated tests: 874
- Unified registered protocols: 17

## Features

- Packet construction and manipulation
- Automatic transport checksums
- Explicit checksum preservation
- Protocol registry
- DNS analysis and construction
- TCP and IPv4 option decoding
- Offline PCAP inspection
- Interactive capture browser
- JSON export
- Field byte highlighting
- Rhai scripting
- Interactive shell and terminal workbench

## Build

    cargo build --release -p rscapy-cli

## Test

    cargo test --workspace --all-targets

## Run

    cargo run -p rscapy-cli -- protocol-list
    cargo run -p rscapy-cli -- shell
    cargo run -p rscapy-cli -- tui

## Status

RScapy is under active development.

Full Scapy compatibility, dedicated packet browsing,
complete protocol coverage and live network validation
remain pending.

Use only on systems and networks you are authorized to test.

## Packet Crafting and Manipulation

RScapy is a native Rust packet crafting, manipulation,
dissection, serialization and network protocol analysis
framework.

Packet manipulation is a first-class project objective,
alongside packet capture and analysis.

### Capabilities

| Feature | Development status |
| --- | --- |
| Packet crafting | Initial implementation |
| Packet manipulation | Initial implementation |
| Raw packet editing | Foundation available |
| Packet dissection | Initial implementation |
| Packet serialization | Supported protocol paths |
| Protocol layer stacking | Partial |
| Automatic checksums | Supported builders |
| Manual wire policies | Foundation available |
| Packet comparison | Initial implementation |
| PCAP processing | Initial implementation |
| Interactive shell | Prototype |
| Terminal workbench | Prototype |
| IPv6 extension inspection | Standalone decoder |
| Unified mutation API | Planned |
| Complete Scapy feature parity | Long-term objective |

### Packet engineering workflow

1. Construct or import a packet.
2. Decode and inspect its protocol layers.
3. Select fields or raw byte ranges.
4. Apply explicit modifications.
5. Serialize using the appropriate wire policy.
6. Validate and compare the resulting packet.
7. Save or explicitly transmit when authorized.

RScapy is developed offline-first.

Some operations in this workflow remain under
development.

### Architecture

- [Packet Manipulation](docs/architecture/PACKET_MANIPULATION.md)
- [IPv6 Extensions](docs/architecture/IPV6_EXTENSIONS.md)
- [Unified Protocol Engine](docs/architecture/UNIFIED_PROTOCOL_ENGINE.md)
- [Application Protocols](docs/architecture/APPLICATION_PROTOCOLS.md)
- [Interactive Shell](docs/architecture/RSCAPY_SHELL_SPEC.md)

### Development status

Current development version: 0.9.0-beta.1

RScapy remains under active pre-release development.

Protocol coverage, API stability, interoperability
and complete packet manipulation remain under
development and validation.

## Protocol Development Foundation

RScapy is a native Rust framework for packet
crafting, manipulation, dissection, serialization,
capture and network protocol analysis.

Version 0.7.0-alpha.7 introduces a shared protocol
catalog, configurable UDP bindings, registered
IPv6 extension headers, DHCP construction and
structured packet mutation foundations.

Raw packet manipulation is available through
the packet-edit command.

### Developer resources

- [Protocol Development Kit](docs/development/PROTOCOL_DEVELOPMENT.md)
- [Protocol Foundation](docs/architecture/PROTOCOL_FOUNDATION.md)
- [Packet Manipulation](docs/architecture/PACKET_MANIPULATION.md)
- [Interactive Shell](docs/architecture/RSCAPY_SHELL_SPEC.md)

The engine remains under active pre-release development.

Protocol completeness, universal checksum
regeneration, full session reassembly and complete
interactive workbench integration are not yet
claimed.

## Core packet engineering tools

- packet-edit: raw byte insertion, replacement and deletion.
- packet-normalize: supported IP length and checksum repair.
- packet-set: selected structured field edits.
- Protocol generator: development-only protocol drafts.

See [Core Completion](docs/architecture/CORE_COMPLETION.md)
for supported operations and limitations.

## Packet lifecycle and interactive manipulation

RScapy provides packet cloning, byte-level comparison,
bounded undo and redo, raw layer-range editing and
supported structured packet modifications.

The Rhai scripting API exposes shared offline packet
inspection and manipulation operations.

Bounded stream reassembly primitives support future
TCP application protocol development.

See [Packet Lifecycle](docs/architecture/PACKET_LIFECYCLE.md)
for implemented capabilities and current limitations.

Full protocol-aware layer stacking, complete TCP session
management and dedicated interactive packet editing
remain under active development.

## Protocol-aware packet layer manipulation

RScapy supports offline packet crafting, manipulation,
dissection and serialization.

Supported IPv6 extension insertion and removal now
update Next Header links, payload lengths and
transport checksums.

See [Layer Engine](docs/architecture/LAYER_ENGINE.md).

General protocol-independent layer dependency
resolution remains under development.

## TCP sessions and application reassembly

RScapy includes bounded TCP session primitives for
offline network protocol analysis.

Capabilities include bidirectional flow tracking,
sequence-aware ordering, retransmission detection,
overlap validation, FIN and RST observations,
session expiration and application message framing.

These primitives support future stream-oriented
protocol implementations.

See [TCP Session Engine](docs/architecture/TCP_SESSION_ENGINE.md)
for the current scope and limitations.

Full endpoint TCP state-machine behavior and
automatic capture-wide session analysis are not
yet implemented.

## Generic protocol dependency resolution

RScapy supports reusable dependency graphs for
packet crafting and packet manipulation.

The dependency engine provides deterministic
resolution ordering, explicit field preservation,
cycle detection, transactional error handling
and bounded wire-field application.

The initial integrated adapter resolves IPv4
and UDP lengths and checksums.

See [Dependency Engine](docs/architecture/DEPENDENCY_ENGINE.md)
for implemented capabilities and limitations.

## Interactive Packet Workbench

RScapy includes a Ratatui workbench for offline
packet crafting, manipulation and inspection.

The workbench provides protocol inspection,
hexadecimal Glance, supported structured field
editing, raw editing, dependency resolution,
normalization, packet comparison, undo and redo.

Launch:

    cargo run -p rscapy-cli --bin rscapy -- workbench

See [Interactive Workbench](docs/architecture/INTERACTIVE_WORKBENCH.md)
for supported commands and current limitations.

## Native packet scripting

Programmable packet crafting and manipulation
are primary architectural features.

See docs/architecture/SCAPY_API_COMPATIBILITY.md
for the staged API compatibility roadmap.

## Common API Registry

RScapy includes a native API metadata registry
for programmable packet crafting, manipulation
and protocol inspection.

The scripting environment provides API discovery,
help, completion, implementation status and
packet byte utilities.

See docs/architecture/COMMON_API_REGISTRY.md.

Planned API entries are not executable functions.

## Layer Composition and PacketList

RScapy supports initial Scapy-style native
layer composition for programmable packet
crafting and manipulation.

    let stack = IP(
        "192.0.2.1",
        "192.0.2.2"
    ) / UDP(49152,9000) / Raw("Hello");

    let pkt = stack.build();

    print(pkt.show());

PacketList provides bounded independent packet
collections.

See docs/architecture/LAYER_COMPOSITION.md
for current capabilities and limitations.

## Unified TUI

Start the interactive native packet crafting
and manipulation environment without arguments:

    rscapy

Use the multiline editor to construct,
inspect and manipulate packets.

F5 executes the script inside the TUI.

See docs/architecture/UNIFIED_TUI_RUNTIME.md
for features and current limitations.

## Native Network I/O and Dracula

RScapy provides packet crafting, packet manipulation
and initial native Ethernet transmission from
its unified interactive TUI.

Start with:

    rscapy

The default appearance uses the Dracula palette.

Offline transmission preview and memory transport
are available without network privileges.

Live Ethernet transmission requires explicit
one-shot permission in the TUI.

See docs/architecture/NATIVE_NETWORK_IO.md.

## Dracula Syntax Highlighting

The default interactive RScapy editor includes
live lexical syntax coloring for packet crafting
and packet manipulation scripts.

Keywords, protocol constructors, strings,
numbers, functions and comments use the
Dracula palette.

No startup argument is required.

The Dracula TUI supports independent panel
scrolling, mouse wheel navigation, keyboard
focus and overflow scrollbars.

## Request and Response Foundation

RScapy supports offline UDP flow correlation
and bounded response collections through the
unified Dracula TUI.

See docs/architecture/REQUEST_RESPONSE.md.

Live Layer 3 and request/response networking
remain under development.

## Architecture direction

RScapy is a native Rust packet manipulation framework with a Dracula TUI.

All end-user packet workflows are intended to be available from the TUI.

The rscapy facade also supports offline Rust applications with default-features disabled.

Current foundation includes Linux IPv4 send, inspector selection and registry metadata.

Live SR, capture integration, generic composition and public publishing remain pending.

## Native Capture Framework

RScapy exposes bounded live and offline capture,
packet manipulation and PCAP/PCAPNG export through
the shared Rust library and Dracula TUI.

See docs/architecture/CAPTURE_FRAMEWORK.md.

## Professional Dracula workspace

The unified TUI provides a dedicated navigation
bar, darker panel surfaces, semantic inspector
styling, colored hexadecimal columns, visible
network state and independent scrolling.

## Generic byte manipulation foundation

Protocol-independent bounded byte operations are available
through the Rust SDK and Dracula scripting runtime.

Typed layer manipulation and generic dependency resolution
remain under development.

## Field and Layer Engine

The shared Rust SDK and Dracula runtime support
typed field reads, layer snapshots, bounded
layer extraction and supported structured edits.

The existing IPv6 extension engine is accessible
inside the TUI with document history.

Generic layer composition remains under development.

## Generic Packet Manipulation Framework

RScapy Alpha.9 provides a shared packet draft
abstraction for the Rust SDK and Dracula TUI.

Registered protocol layers can be composed and
edited before wire encoding.

The architecture reuses Catalog, ProtocolRegistry,
PacketPipeline and the existing packet document.

See docs/architecture/GENERIC_PACKET_ENGINE.md
for supported operations and current limitations.

## Background Capture

The Alpha.10 development branch adds bounded
background capture jobs, nonblocking status polling
and cooperative cancellation.

The synchronous capture interface remains available.

## Interactive workspace

Dracula supports keyboard-resizable panels,
capture packet selection, layer navigation,
absolute-offset layer hex and read-only scrollbar
position control.

## Advanced Dracula Packet Manipulation Workspace

RScapy provides an expandable protocol tree,
protocol-aware hex coloring, searchable workspace
commands and selectable API completion.

The independent Rust SDK and bounded background
capture controller remain available.

Live request-response remains under development.

## Developer SDK

RScapy can be used as a standalone Rust library.

The offline SDK does not require Dracula TUI,
live capture or the scripting runtime.

Run the standalone example:

    cargo run --locked -p rscapy --no-default-features --example offline_packet

See:

- [SDK guide](docs/development/SDK_RELEASE_GUIDE.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Stable release gates](docs/development/STABLE_RELEASE_GATES.md)

The project remains private and pre-release.

Public publication and licensing are pending.
