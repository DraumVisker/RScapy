# TCP Session and Reassembly Engine

Version: 0.6.0-alpha.5

## Architecture

TCP wire packet
    -> IP boundary validation
    -> TCP segment extraction
    -> Bidirectional flow key
    -> Direction-specific sequence tracking
    -> Bounded stream reassembly
    -> Application message framing
    -> Registered protocol decoder

## Implemented primitives

- Canonical bidirectional endpoint keys.
- Independent direction sequence spaces.
- SYN sequence consumption.
- Bounded sequence wraparound handling.
- Out-of-order segment storage.
- Duplicate byte detection.
- Identical retransmission handling.
- Conflicting overlap rejection.
- Contiguous data delivery.
- FIN boundary tracking.
- Half-closed and closed observations.
- RST observation.
- Explicit idle expiration.
- Bounded session capacity.
- Bounded retained payload history.
- IPv4 and IPv6 TCP segment extraction.
- Two-byte length-prefixed message framing.
- Explicit handoff to registered protocol decoders.

## Memory model

Each direction retains delivered payload history to
detect retransmitted and conflicting bytes.

A direction rejects further data after reaching its
configured history capacity.

The aggregate retained payload capacity is limited
to 16 MiB. Container allocation overhead is additional.

This implementation is suitable for bounded offline
analysis rather than unlimited long-lived TCP streams.

## Sequence model

The first SYN or first observed payload establishes
the sequence origin.

Sequence differences use wrapping 32-bit arithmetic
within the bounded direction history.

Data preceding the selected origin is rejected.

Capture streams without an observed SYN may therefore
have incomplete initial history.

## State model

Session states are observations, not proof of a valid
TCP handshake or endpoint connection state.

BothSynObserved does not mean Established.

ACK validation, receive windows, congestion control,
RST sequence validation, connection tuple reuse and
full TCP state-machine semantics are not implemented.

TCP checksum validation is not automatically
enforced by the wire adapter.

## Application framing

LengthPrefixedFramer handles two-byte big-endian
message lengths and preserves incomplete messages.

Complete messages can be passed explicitly to a
registered decoder through decode_complete.

The framing tests include DNS messages reconstructed
from multiple TCP segments.

Other protocols require their own framing contracts.

## Integration limitations

The primitives are exposed through the native Rust API.

Automatic PCAP session traversal, automatic application
selection, interactive session browsing and general
stream eviction remain pending.

IP fragment reassembly remains a separate requirement.

No live TCP connection is created by this module.
