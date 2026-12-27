# Generic Protocol Dependency Engine

Version: 0.6.0-alpha.6

## Purpose

Provide reusable dependency resolution for native
packet crafting and packet manipulation.

Protocol-specific rules declare their output field,
input dependencies, field width and computation.

The engine validates missing dependencies, duplicate
targets, invalid field widths and dependency cycles.

Rules execute in deterministic topological order.

## Resolution policies

Automatic recomputes registered target fields.

PreserveExplicit retains values explicitly supplied
by the caller while computing remaining fields.

Computed and preserved fields are listed separately
in ResolutionReport.

Failed resolution does not mutate the caller state.

## Wire field application

WireField describes a named unsigned field by its
absolute bit offset and bit width.

The wire adapter supports big-endian bit order,
including unaligned fields.

Out-of-bounds fields, overlapping ranges and values
that exceed field width are rejected.

Bytes and bits outside selected fields are preserved.

## Initial integrated protocol adapter

The initial dependency adapter supports IPv4 UDP
packets with validated options. The adapter derives UDP offsets from IHL and rejects source routing and fragmentation.

Registered rules:

- IPv4 total length.
- IPv4 header checksum.
- UDP length.
- UDP transport checksum.

Checksum rules depend on resolved length fields.

Explicit inconsistent lengths require an explicit
UDP checksum because automatic checksum generation
requires consistent transport boundaries.

## Packet manipulation

    rscapy packet-resolve HEX

    rscapy packet-resolve HEX udp-checksum=0x1234

    rscapy packet-resolve HEX udp-length=9 udp-checksum=0

PacketDocument integrates dependency resolution
with the existing undo and redo mechanism.

## Limitations

This release provides a generic dependency graph
and initial IPv4 UDP integration.

Existing protocol encoders are not automatically
converted into dependency providers.

TCP, ICMP, IPv6, variable-width layout dependencies,
tunnels, nested checksums and arbitrary layer stacks
require additional adapters and integration.

No live network traffic is transmitted.
