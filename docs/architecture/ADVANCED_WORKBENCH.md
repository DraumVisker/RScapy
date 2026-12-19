# RScapy Advanced Workbench

Version: 0.4.0-alpha.1

## New CLI commands

    rscapy build-ethernet SRC DST ETHERTYPE HEX
    rscapy build-vlan VLAN_ID ETHERTYPE HEX
    rscapy build-ipv4-tcp SRC DST SPORT DPORT HEX
    rscapy build-ipv6-udp SRC DST SPORT DPORT HEX
    rscapy field PROTOCOL LAYER FIELD HEX
    rscapy inspect-json PROTOCOL HEX
    rscapy browse PCAP
    rscapy advanced-help

## Architecture

The advanced builder adds independent construction
functions without replacing the verified DNS and IPv4
UDP construction module.

Explicit checksum values are preserved.

IPv4 and TCP options are supported as aligned raw bytes.

Boundary-aware reports distinguish captured IP lengths
from trailing capture bytes.

Field selection reports exact bit ranges and highlights
overlapping bytes.

The capture browser is an offline terminal command loop.

## Pending

- Dedicated Ratatui browser
- DNS registry integration
- Full generic layer composition
- IPv6 extension header decoding
- DHCP and DHCPv6
- Live capture and transmission verification
- Full Scapy interoperability
