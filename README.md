# RScapy

A native Rust framework for packet construction,
dissection, inspection and network protocol analysis.

## Current development status

- Version: 0.5.0-alpha.1
- Development stage: Alpha
- Validated automated tests: 298
- Unified registered protocols: 10

## Features

- Packet construction and manipulation
- Automatic transport checksums
- Explicit checksum preservation
- Protocol registry
- DNS analysis and construction
- TCP and IPv4 option decoding
- Offline PCAP inspection
- Interactive capture browser
- JSON export
- Field byte highlighting
- Rhai scripting
- Interactive shell and terminal workbench

## Build

    cargo build --release -p rscapy-cli

## Test

    cargo test --workspace --all-targets

## Run

    cargo run -p rscapy-cli -- protocol-list
    cargo run -p rscapy-cli -- shell
    cargo run -p rscapy-cli -- tui

## Status

RScapy is under active development.

Full Scapy compatibility, dedicated packet browsing,
complete protocol coverage and live network validation
remain pending.

Use only on systems and networks you are authorized to test.
