# RScapy Protocol Development Contract

## Architecture

Protocol implementations must remain separate from
the terminal UI and network backends.

## Encoding

- Automatic mode computes unspecified dependent fields.
- Manual mode preserves explicit field values.
- Raw mode preserves caller-provided bytes.
- Protocol validation must be separate from memory safety.
- Resource limits apply to all modes.

## Decoding

- Bounds checking is mandatory.
- Unknown payloads should be preserved.
- Malformed input must not panic.
- Strict decoding may reject invalid protocol structures.
- Permissive decoding should report recoverable problems.

## Diagnostics

Protocol implementations should report:

- Invalid field values
- Invalid lengths
- Unsupported extensions
- Checksum mismatches
- Unknown protocol identifiers

## Transport

- Encoding must not implicitly transmit data.
- Interfaces must be selected explicitly.
- Offline tests must never transmit physical network traffic.
- The memory backend is the default test transport.

## Required protocol tests

1. Known binary fixture decoding.
2. Encoding against an independent fixture.
3. Decode and encode roundtrip.
4. Truncated inputs.
5. Invalid field values.
6. Unknown payload preservation.
7. Explicit field preservation.
8. Resource limit enforcement.
9. Automatic field computation.
10. Permissive diagnostic behavior.

## Current limitations

Wire policies are defined but require integration
with the protocol encoder contract.

The generic reassembly buffer is not yet a complete
TCP or IP reassembly implementation.

Job state management is not an asynchronous scheduler.

The live transmitter is a library API and is not
automatically connected to the interactive shell.

## Shared metadata and external extensions

Catalog::protocol_metadata returns typed registry metadata.

protocol_info(name) exposes standard metadata inside the TUI.

The SDK integration test registers an external test protocol and round-trips an edited field through the same Catalog.

Runtime loading of external Rust plugins is not implemented.
