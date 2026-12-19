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
