# IPv6 Extension Header Engine

Version: 0.5.0-alpha.3

## Implemented

Standalone bounded parser for:

- Hop-by-Hop Options.
- Destination Options.
- Generic Routing headers.
- Fragment headers.
- Extension header chaining.
- Header offsets and lengths.
- Unknown option preservation.
- Fragment identification.
- Reassembly requirement detection.

## CLI

    rscapy inspect-ipv6-ext HEX

Input begins with an IPv6 base header.

The registered protocol count remains 13.

## Limitations

Routing-type-specific validation, jumbograms,
AH, ESP, full reassembly, extension construction,
unified integration and transport checksum
verification across extension chains remain pending.

This module performs offline inspection.
