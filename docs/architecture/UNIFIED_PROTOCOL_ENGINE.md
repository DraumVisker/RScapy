# Unified Protocol Engine

Version: 0.5.0-alpha.1

## Commands

    rscapy protocol-list
    rscapy inspect-unified PROTOCOL HEX
    rscapy decode-options tcp HEX
    rscapy decode-options ipv4 HEX
    rscapy unified-help

## DNS

DNS is registered as a Protocol implementation in
the unified registry.

A valid DNS message carried by a complete UDP datagram
on source or destination port 53 becomes a packet layer.

Malformed or unsupported application data remains raw.

DNS template encoding preserves the original message
and supports explicit edits to fixed header fields.

## Options

TCP options support MSS, window scale, SACK permitted,
SACK blocks and timestamps.

IPv4 options support bounded parsing and type names.

Unknown options are retained as bytes.

## Boundaries

The unified decoder uses declared IP packet lengths
to separate network data from trailing capture bytes.

## Compatibility

Existing builders and inspection commands remain available.

The unified API is currently opt-in through the new
inspect-unified command.

Application binding is implemented as a bounded
post-decode promotion step.

Generic registry-based application dispatch is pending.

Full DNS record construction and DNS over TCP are pending.

DHCP, DHCPv6, IPv6 extension chains, complete reassembly,
dedicated Ratatui browser and live network validation
remain pending.
