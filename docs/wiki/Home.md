# Learning RScapy: a practical handbook

Build a packet, inspect its fields, and compare it with a saved capture. All examples below run offline. RScapy is a Rust framework with an embedded Rhai editor, not a Python Scapy interpreter. Protocol and scripting coverage are partial. The [compatibility guide](../development/SCAPY_COMPATIBILITY.md) explains the optional `--scapy-views` defaults in RScapy 1.2.0.

[RScapy vs Scapy: offline benchmark](../development/BENCHMARKS.md#scapy-comparison) · [Offline Rhai workflows in 1.2.0](../RSCAPY_COMMANDS.md#offline-rhai-workflows)

[Vim-style script editing](../KEYBOARD_SHORTCUTS.md#vim-style-editing) · [Live networking qualification](../development/STABLE_RELEASE_GATES.md#live-networking-qualification)

RScapy is independently developed and maintained by DraumVisker. External code contributions are not currently accepted. Bug reports, feature suggestions, and responsible security disclosures are welcome.

## Start here

New to packet analysis? Follow the [eight-chapter packet course](Packet-Course.md) from installation through a final offline lab. Each chapter includes a result you can check. For individual tasks, use the [cookbook](Cookbook.md).

1. [Install with Cargo](../RSCAPY_HANDBOOK.md#install-and-run) and check `rscapy --version`.
2. [Build your first packet](Cookbook.md#build-and-inspect) in the Dracula workspace or use the terminal example below.
3. [Read a capture](../RSCAPY_HANDBOOK.md#read-and-write-captures) and [draw the relationships](../VISUALIZATION.md).
4. [Use the Rust SDK](../RSCAPY_HANDBOOK.md#use-the-rust-sdk) or [implement a protocol](../development/PROTOCOL_DEVELOPMENT.md).
5. [Define a fixed header and load a registry profile](../development/PROTOCOL_DEVELOPMENT.md#atomic-extensions-and-profiles).

## First packet, no capture device required

```sh
rscapy script-eval 'let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hello")).build(); pkt.graph()'
```

Find IPv4 at offset 0, UDP at 20 and Raw at 28. The payload adds five bytes for a total of 33. If you see `command not found`, check the [installation instructions](../RSCAPY_HANDBOOK.md#install-and-run).

## Choose a path

| I want to… | Read next |
| --- | --- |
| Learn the editor, shell and workbench | [User guide](../USER_GUIDE.md) · [Keyboard shortcuts](../KEYBOARD_SHORTCUTS.md) |
| Edit fields and check wire bytes | [Cookbook](Cookbook.md) · [Packet lifecycle](../architecture/PACKET_LIFECYCLE.md) |
| Understand capture modes | [AsyncSniffer](../ASYNC_SNIFFER.md) · [Dashboard](../../crates/rscapy-tui/LIVE_DASHBOARD.md) |
| Inspect Wi-Fi frames | [Offline 802.11 walkthrough](../RSCAPY_HANDBOOK.md#inspect-wi-fi-offline) |
| Look up a method | [Scripting reference](../development/COMMANDS.md) · [CLI reference](../README.md#cli-command-index) |
| Migrate from Scapy | [Compatibility](../development/SCAPY_COMPATIBILITY.md) · [Feature status](../development/FEATURES.md) |
| Debug a problem | [Troubleshooting](../RSCAPY_HANDBOOK.md#troubleshooting-and-safety) |
| Feedback | [Reporting guide](../CONTRIBUTING.md) · [Quality gates](../development/QUALITY_GATES.md) · [Security](../SECURITY.md) |

Use the current command reference to check availability. Older architecture notes and milestone reports document earlier versions, not promises about the current release.
