
# Request and Response Foundation

Version: 0.7.0-alpha.7

RScapy provides native packet manipulation,
construction and inspection.

This milestone introduces offline response
matching through the existing Rhai runtime.

No startup argument is required.

## APIs

    answers(response, request)
    sr_memory(request, candidates)
    sr1_memory(request, candidates)

ResponseSet properties:

    result.answered
    result.unmatched
    result.invalid

ResponseSet methods:

    result.responses()
    result.summary()

The candidate collection is bounded by the
existing PacketList capacity.

The matcher compares reversed source and
destination addresses and UDP ports.

## Limitations

This is flow-level correlation, not proof
of a genuine application response.

Duplicate matching packets remain separate.

Only unfragmented IPv4 UDP and IPv6 UDP
without extension headers are supported.

Checksums and application transaction IDs
are not verified by this matcher.

Invalid and unsupported candidates are counted
separately from structurally valid mismatches.

An unsupported request produces an error.

sr1_memory returns Unit when no response matches.

No capture, live transmission, routing, retries
or network timeout is introduced here.

Live send, sr, sr1, srp and srp1 remain planned.

Existing sendp permission behavior is unchanged.

Dracula, syntax highlighting and independent
panel scrolling are preserved.

## Robustness checks

Deterministic malformed-input tests cover short buffers and header values.

The response_throughput example measures offline UDP correlation.

This is not a complete fuzz campaign or a production throughput guarantee.
