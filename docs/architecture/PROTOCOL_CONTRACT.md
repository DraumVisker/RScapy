# RScapy Protocol Development Contract

## Contract 1: Rust source compatibility

`PROTOCOL_CONTRACT_VERSION` is `1`, independent of the application release. `Protocol` is object-safe, `Send + Sync`, and defaults to contract 1. Registration checks the exact version before insertion; a rejected registration must leave the registry unchanged. Recompile extensions with the SDK: this is not a shared-library ABI or a sandbox for untrusted Rust code.

Within this contract, new optional hooks must have behavior-preserving defaults. Removing existing methods, adding required trait methods or struct fields, changing offset units or changing wire semantics requires a new contract and a documented migration. Treat additions to non-exhaustive enums as possible; include a fallback match arm. Use error variants rather than matching display strings. Contract 1 is the proposed baseline for 1.0, not a declaration of release readiness.

## SDK entry points

Use `rscapy::prelude::*`. `Catalog::try_register`, `try_decode` and `try_encode` preserve typed `Error` values. `register`, `decode` and `encode` retain their `Result<_, String>` signatures. Exact error wording is not part of the compatibility guarantee. The RC now reports nested budget failures as `ResourceLimitExceeded` rather than `InvalidField`. The independent [custom codec example](../../crates/rscapy/examples/custom_protocol.rs) exercises the API without private modules.

```sh
cargo run --locked -p rscapy-sdk --no-default-features --example custom_protocol
cargo test --locked -p rscapy-sdk --no-default-features --test core_contract_v1
cargo xtask check-downstream
```

The example should report `sample: round trip OK, value=42`. The contract tests also bind a decode-only marker after an IPv6 extension and UDP, verify byte offset 56 and enforce the combined layer limit. No interface is opened.

## Metadata and dispatch

- Keep metadata immutable. Use `ProtocolMetadata::validate()` to check names, duplicates and bit widths before registration. Protocol IDs are normalized separately. Display and field names must not be blank or contain control characters. Boolean widths are one bit; integer, flag and enum widths are 1–128 bits when declared.
- `DecodeContext::offset` is an absolute byte position. Parents run outermost to innermost. `FieldSpan` uses **bits relative to the current layer**. `consumed` counts nonzero header bytes, not any trailer. Report a trailer length only when the bytes are present; it cannot overlap the header.
- Use generic layer bindings for nested codecs. A UDP application probe must consume the complete payload and have no trailer. An unrecognized or malformed application leaves the opaque bytes available if no other candidate accepts them. Configuration, resource, arithmetic, I/O and internal errors are not candidate misses.
- Limits are cumulative across the packet, including fields nested inside lists and structures. Packet budget bytes count field names, text and byte values plus the payload, separately from the input wire-size check. A limit is inclusive. Overflow must not wrap, and permissive decoding does not waive limits.

## Architecture

Protocol implementations must remain separate from
the terminal UI and network backends.

## Encoding

- Automatic mode computes unspecified dependent fields.
- Manual mode preserves explicit field values.
- Raw mode preserves caller-provided bytes.
- Protocol validation must be separate from memory safety.
- Resource limits apply to all modes.

## Decoding

- Bounds checking is mandatory.
- Unknown payloads should be preserved.
- Malformed input must not panic.
- Strict decoding may reject invalid protocol structures.
- Permissive decoding should report recoverable problems.

## Diagnostics

Protocol implementations should report:

- Invalid field values
- Invalid lengths
- Unsupported extensions
- Checksum mismatches
- Unknown protocol identifiers

## Transport

- Encoding must not implicitly transmit data.
- Interfaces must be selected explicitly.
- Offline tests must never transmit physical network traffic.
- The memory backend is the default test transport.

## Required protocol tests

1. Known binary fixture decoding.
2. Encoding against an independent fixture.
3. Decode and encode roundtrip.
4. Truncated inputs.
5. Invalid field values.
6. Unknown payload preservation.
7. Explicit field preservation.
8. Resource limit enforcement.
9. Automatic field computation.
10. Permissive diagnostic behavior.

## Current limitations

The pipeline passes automatic or manual mode through `EncodeContext`; a codec must implement its own protocol-specific calculations. Raw encoding bypasses codec dispatch, not packet-size checks. Standard network length boundaries, IPv6 extension traversal and UDP application selection remain catalog adapters, not requirements on the generic registry or pipeline.

The generic reassembly buffer is not yet a complete
TCP or IP reassembly implementation.

Job state management is not an asynchronous scheduler.

The live transmitter is a library API and is not
automatically connected to the interactive shell.

## Shared metadata and external extensions

Catalog::protocol_metadata returns typed registry metadata.

protocol_info(name) exposes standard metadata inside the TUI.

The SDK integration test registers an external test protocol and round-trips an edited field through the same Catalog.

Runtime loading of external Rust plugins is not implemented.

## Discovery under contract 1

`Protocol::capabilities()` defaults to undeclared (`None`) for each capability. `Some(false)` explicitly means unsupported. Encoding and field spans can cover selected forms or fields; neither guarantees full protocol coverage. `Catalog::protocol_info` resolves aliases and reports explicit mappings, not implicit routing shortcuts. `ProtocolInfo::describe()` generates a reference from metadata without probing the decoder. See [atomic installation and profile examples](../development/PROTOCOL_DEVELOPMENT.md#atomic-extensions-and-profiles).
