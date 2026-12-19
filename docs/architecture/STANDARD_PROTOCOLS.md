# RScapy Standard Protocol Engine

## Initial supported headers

Ethernet II, ARP, VLAN, stacked VLAN, IPv4, IPv6,
TCP, UDP, ICMP and ICMPv6.

## Analysis

- Protocol metadata
- Human-readable descriptions
- Exact field offsets
- IPv4 checksum warnings
- ARP request explanations
- Readable Ethernet and IP addresses

## Limitations

This implementation covers initial base headers.

Transport pseudo-header checksum integration is pending.
IPv6 extension headers are not dissected.
IPv4 and TCP options are preserved but not decoded.
ICMP message-specific bodies are preserved as payload.
Nested payload boundaries and padding need refinement.
Interactive registry integration remains pending.
Full Scapy compatibility remains unverified.

All automated tests operate offline.
