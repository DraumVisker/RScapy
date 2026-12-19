# RScapy Interactive Analysis

## CLI commands

    rscapy inspect ethernet HEX
    rscapy inspect ipv4 HEX
    rscapy inspect dns HEX
    rscapy inspect-pcap capture.pcap
    rscapy analysis-help

## Rhai functions

    inspect_hex("udp", "0035123400080000")
    inspect_packet("ethernet", packet)

## Implemented scope

- Readable protocol fields
- Ordered field presentation
- Hidden internal header templates
- ARP address formatting
- Named TCP flags
- Transport checksum verification
- DNS questions and basic resource records
- Bounded DNS compression traversal
- Offline capture analysis

## Limitations

DNS is an analysis extension, not a complete
registered construction protocol.

DNS over TCP framing is pending.

Compressed names inside RDATA remain raw bytes.

UDP port 53 is a protocol candidate.

Transport checksum checks require directly decoded
network and transport headers.

IPv6 extension chains and complete fragment
reassembly remain pending.

The capture command reads at most 20 records.

Dedicated TUI packet browsing remains pending.

No automated test transmits network traffic.

## Recovery

Failed generated sources and logs are preserved
under .local/failed.

Original files are restored from .local/backups.
