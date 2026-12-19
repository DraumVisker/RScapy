# RScapy Foundation 0.1.0-alpha.1

## Scope

Native Rust framework for packet engineering.

The foundation is independent of real protocol modules.

## Public API

Use rscapy::prelude for the common framework types.

Use CheckedPipeline for resource-accounted packet
encoding and decoding.

## Layer architecture

1. Binary and bit processing
2. Field values and schemas
3. Protocol registry and bindings
4. Context-aware packet pipeline
5. Wire policies and diagnostics
6. Transport abstractions
7. Capture file processing
8. Session and reassembly utilities
9. Script engine
10. Interactive shell and TUI

## Safety

Malformed protocol data is distinct from unsafe
program behavior.

Resource checks remain mandatory in every mode.

Encoding and decoding do not implicitly transmit
network traffic.

All integration tests use offline data.

## Protocol development

Each protocol must provide:

- Metadata
- Field definitions
- Decode implementation
- Encode implementation
- Context-aware behavior where necessary
- Binding rules
- Independent binary fixtures
- Truncation tests
- Explicit field preservation tests
- Resource limit tests

## Known limitations

- Recursive field accounting measures logical data,
  not total allocator consumption.
- Decoding budgets are checked after protocol callbacks.
- Outer fields may not be finalized before inner encoding.
- Complete multi-pass field dependency resolution is pending.
- Worker cancellation is cooperative.
- Workers are not yet integrated with the TUI scheduler.
- PCAPNG writer implements essential blocks only.
- Full PCAPNG metadata roundtrip is pending.
- Native protocol coverage is not yet implemented.
- Registry completion is not yet wired into every UI.
- Live transmission is a library API.
- Full Scapy interoperability is unverified.
- Complete flow-aware TCP/IP reassembly is pending.
- Offline input generation is not a full fuzzing framework.
