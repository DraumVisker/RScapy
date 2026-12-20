
# Field and Layer Engine

The shared Field Engine uses the existing protocol
registry and unified decoder.

LayerSnapshot exposes:

- Protocol identifier
- Layer index
- Wire offset
- Wire length
- Typed public fields

Internal fields are not exposed through snapshots.

The Rust SDK preserves native FieldValue types.

The Rhai adapter converts supported values to
integers, floats, booleans, strings, blobs,
arrays and maps.

Values exceeding Rhai integer range are rejected.

Structured editing currently supports the existing
unsigned IPv4, IPv6, UDP and TCP field allowlist.

The editor does not silently truncate field values.

Structured mutations reuse the packet document
and preserve undo and redo history.

IPv6 extension insertion and removal reuse the
existing extension engine.

Supported inserted extensions:

- Hop-by-Hop
- Destination Options

Extension indices are zero-based and refer to
the IPv6 extension chain, not every decoded layer.

Generic arbitrary layer insertion, complete typed
field editing and registry-driven composition
remain pending.

All operations in this module are offline.
