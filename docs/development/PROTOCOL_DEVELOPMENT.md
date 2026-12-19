# RScapy Protocol Development Kit

## Design objective

Adding a new protocol should primarily require a
protocol implementation, registration, bindings,
fixtures and tests.

CLI and TUI must not contain protocol-specific
packet parsing logic.

## Protocol contract

Every standard or contributed protocol should
implement the shared Protocol trait.

Required responsibilities:

- Define protocol identity and field metadata.
- Decode bounded byte input.
- Encode fields and payload.
- Preserve unknown wire information where possible.
- Report malformed input without panicking.
- Enforce resource limits.
- Support explicit user-selected field values.

Optional responsibilities include field spans,
context-aware encoding and semantic explanations.

## Catalog

Catalog::standard provides the standard registry,
resource limits and shared packet pipeline.

Catalog::register accepts new Protocol implementations.

Catalog::bind_udp adds instance-specific application
protocol bindings without changing the parser.

LayerBindings handles existing field-based binding.

## Adding a protocol

1. Read the protocol specification.
2. Define its wire format and metadata.
3. Implement Protocol::decode.
4. Implement Protocol::encode.
5. Register the protocol.
6. Add the appropriate layer binding.
7. Add known-good packet fixtures.
8. Add malformed and truncated fixtures.
9. Add encode/decode regression tests.
10. Run all workspace quality gates.

## Acceptance requirements

- No unsafe Rust in protocol parsers.
- No unchecked input-dependent memory access.
- No unbounded recursion.
- No automatic live network transmission.
- Valid and malformed inputs are distinguished.
- Unknown fields are preserved where supported.
- All existing regression tests continue to pass.

## Remaining engine limitations

General dynamic TCP application classification,
complete transport checksum regeneration,
protocol-aware session reassembly, automatic layer
dependency updates, complete lossless round trips,
and full UI integration still require development.

This SDK is an alpha extension contract.

## Protocol scaffolding

    python3 scripts/new_protocol.py PROTOCOL_NAME

Templates are maintained separately under scripts/templates.

Generated modules are incomplete development drafts.

Implement the wire format, metadata, decoding, encoding,
validation and actual tests before registering the protocol.

## Packet lifecycle integration

Protocol implementations should preserve accurate
consumed lengths and field metadata.

The shared packet lifecycle uses decoded layer offsets
for raw insertion and removal operations.

Application decoders must not assume that one TCP
segment contains a complete application message.

Use explicit framing and bounded stream buffering.

## TCP application protocol development

TCP application decoders must not assume packet
boundaries are application message boundaries.

Use the TCP session primitives to reconstruct
contiguous direction-specific data.

Implement a protocol-specific framing contract.

Pass only complete application messages to the
registered protocol decoder.

LengthPrefixedFramer provides a bounded two-byte
length-prefixed framing implementation suitable
for initial DNS-over-TCP development.

See architecture/TCP_SESSION_ENGINE.md.

## Protocol dependency registration

Protocol-specific dependency rules can use the
shared DependencyGraph.

Declare input dependencies, output field identifiers,
bit widths and computation functions.

Use explicit field origins to distinguish user
overrides from automatically derived values.

Test dependency cycles, missing inputs, overflow,
transactional failures and wire preservation.

The initial integrated adapter is IPv4 UDP.

Additional protocol integration is still required.
