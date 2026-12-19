
# Developer SDK foundation

The existing rscapy facade is the Rust entry point.

Core construction, decoding and manipulation remain independent of TUI.

The default feature set preserves the previous facade behavior.

Use default-features = false for an offline packet-only dependency.

Optional features:

- network-io
- pcap
- sessions
- scripting

The scripting feature includes network-io for compatibility.

The public API remains experimental and is not published to crates.io.
