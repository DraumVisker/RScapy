
# Generic Packet Engine

Version: 0.7.0-alpha.9

PacketDraft uses existing Packet, Layer, Fields,
Catalog, ProtocolRegistry and PacketPipeline.

No independent wire encoder is introduced.

## Construction

A draft can be created from registered protocol
identifiers and typed public fields.

Complete recognized packets can be imported.

Draft edits are transactional and resource bounded.

Draft offsets are not authoritative until encoding.

The draft is separate from the final wire packet.

## Operations

- Append, insert, remove and replace layers.
- Change supported public fields.
- Replace or clear raw payload.
- Build with the existing wire policy.
- Apply an automatic draft to an existing packet.
- Preserve packet document undo and redo.

## Dependencies

Automatic encoding repairs supported Ethernet,
VLAN, IP and transport dependencies.

The existing IP normalizer calculates checksums.

Unsupported chains fail rather than claiming
successful general dependency resolution.

Manual encoding delegates to existing protocol
encoders and does not guarantee all fields can
be overridden.

Protocol-specific encoders can require templates.

DNS, DHCP, custom encoders and extension chains
retain their existing codec limitations.

The standard TUI catalog is recreated for each
operation. Persistent custom TUI registry loading
is not implemented.

## Resource limits

Maximum draft layers: 32.

Maximum field and payload storage: 65535 bytes.

Maximum encoded packet: 65535 bytes.

## Testing

Bounded offline mutation regression exercises
truncated imports and supported field variations.

This is not a comprehensive fuzzing campaign.

No live network operations are required.

## Alpha.9 scope

This version establishes generic draft operations.

Complete protocol coverage, all typed field
conversions, generalized binding inference,
persistent custom TUI registry, comprehensive
fuzzing and byte-exact roundtrip guarantees
remain future work.
