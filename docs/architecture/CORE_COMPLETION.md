# Core Engine Completion

Version: 0.6.0-alpha.2

## IP normalization

The packet-normalize command regenerates supported
IPv4 and IPv6 lengths and upper-layer checksums.

Supported paths include TCP, UDP, ICMPv4 and ICMPv6.

Input must begin at the IP header. All supplied bytes
are treated as the intended IP packet, not capture padding.

Malformed IPv4 options, source routing, fragments, IPv6 routing headers
and special pseudo-header cases are rejected.

This is not a universal checksum implementation.

## Structured manipulation

The packet-set command edits selected unsigned fields
through the catalog and existing packet encoder.

The resulting packet is normalized and decoded again
to verify the edited value.

Unrelated wire fields are not guaranteed to remain
byte-for-byte identical.

## TCP binding

TcpBindings provides explicit classification of a
complete TCP application message.

Automatic stream classification and TCP reassembly
remain pending.

## Protocol generator

    cargo xtask new-protocol example

The generator uses separate templates under
scripts/templates.

Drafts do not change the production registry.

## Remaining work

- Universal protocol dependency resolution.
- Complete TCP stream reassembly.
- Universal lossless serialization.
- Generic layer insertion and removal.
- Unified Rhai and Shell APIs.
- Dedicated interactive packet editor.
- Fuzzing and interoperability validation.
