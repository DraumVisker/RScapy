
# RScapy 1.0 Release Candidate Scope

## Supported foundation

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
- Full fuzzing and live network acceptance are pending.

## Stability

This candidate does not establish stable API
compatibility or authorize public distribution.

Known limitations must be explicitly accepted
or resolved before assigning version 1.0.0.

## Offline SDK example

    cargo run --locked -p rscapy --no-default-features --example offline_packet
