# RScapy Packet Analysis Architecture

## Design

Packet analysis is a read-only operation.

Decoders produce structured layers and field values.

The inspector combines decoded values with protocol
metadata and optional exact bit locations.

The display engine renders independent analysis
reports for use by TUI, shell and Rust applications.

## Protocol author requirements

Every protocol should provide:

- Human-readable name
- Protocol description
- Field descriptions
- Exact field spans when known
- Layer explanation when useful

Field spans are relative to their protocol layer.

The inspector converts them to absolute packet
bit offsets.

Unknown field locations must remain unknown.
Never fabricate field offsets.

## Advisor rules

Findings contain:

- Severity
- Stable diagnostic code
- Human-readable message
- Optional byte offset
- Suggested investigation

Malformed data does not establish malicious intent.

Do not automatically modify a packet to resolve
a diagnostic finding.

## Offline demonstration

    cargo run -p rscapy-packet --example inspect -- 45 00 00 14

## Current limitations

The demonstration inspects raw bytes.

Protocol-specific analysis requires registered
protocol implementations.

Generic diagnostics cover structural consistency.

Checksum, TCP state and protocol-specific advice
require additional protocol-aware rules.

The display engine is not yet connected to the
interactive TUI or shell.

A consistent structural report does not prove that
a packet complies with its protocol specification.

Byte comparison is positional, not sequence alignment.
