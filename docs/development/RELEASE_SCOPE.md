
# RScapy 1.0.0 Release Scope

## First stable release target

The CLI is distributed through GitHub source and a Linux `x86_64-unknown-linux-gnu` binary. The [registry distribution](SDK_RELEASE_GUIDE.md) separates the `rscapy` application from the `rscapy-sdk` library. The workspace defaults to `publish = false`. The release assets are the source archive, a Linux CLI archive and `SHA256SUMS`. Verify both archives with `sha256sum --check SHA256SUMS` before extracting them.

Build from the locked workspace with current stable Rust (edition 2024), a C linker, pkg-config and libpcap development files. The local qualification environment used Rust 1.100.1 and libpcap 1.11.1. These are tested versions, not minimum versions. The [published Linux binary](https://github.com/DraumVisker/RScapy/releases/tag/v1.0.0) links to glibc and `libpcap.so.0.8`. The separate Arch Linux build links to `libpcap.so.1`. On Arch, [install from source](../README.md#install-with-cargo) rather than creating a compatibility symlink. Other platforms are not part of this qualification.

The target is the documented offline subset: [CLI operations](../README.md#cli-command-index), implemented offline [Rhai entries](COMMANDS.md), and tested [SDK workflows](SDK_RELEASE_GUIDE.md). A partial entry covers only documented cases and is not a general stability promise. The interactive workspace requires final terminal acceptance. The list below includes experimental functionality; not every interface is covered.

## Included functionality

- Offline packet construction and manipulation.
- Registered protocol metadata.
- Typed packet fields.
- Generic draft construction.
- Supported structured editing.
- Packet document undo and redo.
- Bounded byte operations.
- PCAP and PCAPNG collections.
- Background capture controller.
- Dracula terminal interface.
- Independent Rust SDK.

## SDK features

- network-io
- pcap
- sessions
- scripting

The offline SDK is available with default features
disabled.

## Known limitations

- The unified registry includes six decode-only Wi-Fi entries. See the [current feature inventory](FEATURES.md) for codec limits.
- Custom registrations can be shared through a synchronous `Framework` scope. They are not global, persisted or automatically inherited by worker threads or separate CLI processes.
- Protocol-specific construction limitations.
- Incomplete generalized dependency inference.
- Partial typed field editing.
- Live request-response is not implemented.
- Complete asynchronous scripting is not implemented.
- Standard and contrib protocol extension crates
  do not represent complete protocol ecosystems.
- Coverage-guided testing of malformed packet and capture inputs remains pending.

## Exclusions and acceptance

The first stable contract excludes raw transmission, live request/response, general asynchronous scripting, arbitrary typed edits and dependency inference, persistent TUI registries, full Wi-Fi support and upstream Scapy parity. Live capture remains experimental. [Controlled loopback acceptance](V1_RELEASE_PLAN.md#qualification-checkpoint) covers the tested executable only. Exclusion from the stable contract does not waive permission, cancellation, timeout, data preservation or resource-limit tests for shipped code.

Before distributing a binary, review its third-party notices, test installation on the intended platform, publish the matching source revision and checksums, and verify the [release gates](STABLE_RELEASE_GATES.md). Cargo installs the CLI from source; crates.io packages do not contain the GitHub release binary.

## Stability

Version 1.0.0 establishes the documented offline subset as the compatibility baseline. Partial and planned interfaces, live operations and platform-specific rendering are not stability guarantees. Live networking remains under active development and is not production-ready. This release is not intended for production-critical monitoring or enforcement.

## Offline SDK example

    cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet
