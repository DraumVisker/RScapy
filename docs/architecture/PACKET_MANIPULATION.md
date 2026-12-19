# RScapy Packet Manipulation

RScapy is a native Rust packet crafting, manipulation,
dissection, serialization and network protocol
analysis framework.

Packet manipulation is a first-class project objective,
alongside packet capture and analysis.

## Available foundations

- Structured packet fields.
- Supported encoders and decoders.
- Bounded raw byte replacement.
- Raw byte append and truncate.
- Protocol-specific construction.
- Supported length calculation.
- Supported checksum calculation.
- Automatic, manual and raw wire policies.
- Field offsets and hexadecimal inspection.
- Packet comparison.
- PCAP processing.
- Offline packet analysis.

## Planned capabilities

- Unified field and payload mutation.
- Layer insertion and removal.
- General protocol layer stacking.
- Derived field recalculation.
- Lossless decode-edit-encode round trips.
- Unknown field and option preservation.
- Explicit manual wire values.
- Malformed offline test fixtures.
- Interactive packet editor.
- Native Rust manipulation API.
- Rhai manipulation API.
- Batch offline capture transformations.
- Before-and-after packet comparison.
- IPv6 extension construction.
- Protocol-aware fragmentation and reassembly.

These are objectives, not claims of complete
implementation.

## Manipulation policies

Automatic mode resolves supported derived fields.

Manual mode preserves explicit wire values where
supported by the corresponding protocol encoder.

Raw mode operates directly on bounded byte buffers.

## Operational boundaries

Inspection must not silently mutate or transmit packets.

Offline operation is the default.

Packet transmission requires explicit user action.

Resource limits remain active during manipulation.

Malformed fixtures are intended for protocol research,
parser testing and authorized laboratory work.

## Catalog-based manipulation foundation

Version 0.6.0-alpha.1 introduces:

- Shared Catalog-based decoding and encoding.
- Structured field replacement.
- Bounded payload replacement.
- Raw byte insertion, replacement and deletion.
- IPv6 extension header encoding.
- BOOTP and DHCP message encoding.
- Configurable UDP application bindings.

The raw packet-edit command modifies a byte buffer
without recalculating derived protocol fields.

Automatic checksum dependency management across
all protocol layers remains a separate milestone.

## Checksum and length regeneration

Version 0.6.0-alpha.2 introduces packet-normalize
and packet-set.

Raw byte edits do not automatically normalize packets.

Supported structured edits pass through serialization,
IP normalization and field verification.

General lossless manipulation remains under development.

## Packet lifecycle

Version 0.6.0-alpha.3 adds a bounded PacketDocument
abstraction with original-byte preservation, cloning,
undo, redo, comparison and transactional edits.

Layer-range operations modify raw bytes at decoder
identified offsets.

Protocol-aware dependency repair for arbitrary
layer insertion and removal remains pending.

## Protocol-aware layer operations

The layer engine supports insertion and removal of
empty IPv6 Hop-by-Hop and Destination Options headers.

Supported operations repair Next Header links,
IPv6 payload lengths and transport checksums.

PacketDocument integrates these edits with bounded
undo and redo history.

See LAYER_ENGINE.md for limitations.

## Session-aware packet engineering

TCP session primitives provide bounded offline
reassembly of direction-specific byte sequences.

Reassembled application messages are distinct from
original captured packets.

Editing a packet does not automatically rewrite an
entire TCP connection or adjust sequence numbers
in other packets.

Connection-wide transformation remains a separate
engineering requirement.

## Generic dependency resolution

RScapy provides deterministic dependency ordering,
automatic and explicit field policies, transactional
resolution and bounded wire-field application.

The initial IPv4 UDP adapter supports length and
checksum resolution without rewriting unrelated
packet bytes.

See DEPENDENCY_ENGINE.md for the current scope.

## Interactive packet manipulation

The dedicated Ratatui workbench exposes existing
packet editing and inspection operations through
a shared Workbench command model.

Supported operations include cloning through
PacketDocument, raw editing, supported structured
field edits, dependency resolution, normalization,
comparison, undo and redo.

See INTERACTIVE_WORKBENCH.md.
