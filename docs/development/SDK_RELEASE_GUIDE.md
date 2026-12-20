
# RScapy SDK Release Guide

Version: 0.9.0-beta.1

The public facade is the rscapy crate.

The SDK does not require the terminal UI.

## Local dependency

    rscapy = { path = "/path/to/RScapy/crates/rscapy", default-features = false }

## Features

- Default: network-io, pcap, sessions, scripting.
- network-io: native packet IO backends.
- pcap: capture collections and PCAP processing.
- sessions: session infrastructure.
- scripting: Rhai integration and network IO.

The minimal offline feature configuration excludes
the optional network and scripting dependencies.

## Offline example

    cargo run --locked -p rscapy --no-default-features --example offline_packet

## Public API

The prelude provides packet construction,
typed fields, protocol registration, packet
drafts, layer inspection and bounded byte edits.

Beta APIs may still change.

## Publication

Internal path dependencies include exact
workspace version requirements.

Publication is disabled for every workspace crate.

The standard and contributed protocol crates
are reserved extension locations, not complete
protocol ecosystems.

Registry availability, licensing, dependency
publication order and normalized package builds
must be verified before crates.io publication.
