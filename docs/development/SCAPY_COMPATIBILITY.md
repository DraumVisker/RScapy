# Scapy compatibility tracker

Reference: Scapy 2.8.0. RScapy uses native Rust and Rhai, not the Python runtime.
The target is equivalent offline workflows, not source compatibility with Python.
This is a work in progress. `api_counts()` counts local registry entries; it is not a percentage of Scapy implemented.

## Porting contract

Implement packet behavior in the Rust SDK first. Rhai, CLI and TUI are consumers,
not separate implementations. Scapy 2.8.0 is a behavioral reference for synthetic
offline fixtures, not a runtime dependency. Preserve RScapy's registry and custom
bindings, resource limits, typed field snapshots, undo/redo, session persistence,
terminal workbench and capture metadata. Add explicit views or overloads when the
reference behavior differs. Do not remove extensions to match the Python API.

### Native packet access

```rust
use rscapy::prelude::{FieldValue, Packet};

fn inspect(bytes: &[u8]) -> Result<(), String> {
    let packet = Packet::from_bytes("IP", bytes)?;
    if let Some(FieldValue::Unsigned(port)) = packet.getfieldval("dport") {
        println!("Destination port: {port}");
    }
    for name in packet.layers() {
        println!("{name}");
    }
    Ok(())
}
```

`packet.layers` still contains only decoded headers. `packet.layers()` includes
nonempty trailing bytes as `raw`, without inserting an extra header into the
encoder or changing header indexes. `firstlayer`, `lastlayer`, `getlayer`,
`getlayer_nth` and `layer_at` return optional detached `LayerSnapshot`s.
`getfieldval` searches public fields from the outside in. For custom bindings,
use the packet returned by your existing `Catalog::decode` directly.

## Reproducible inventory

Generate the local API inventory and run the offline compatibility checks from the workspace root:

```sh
cargo run --locked --quiet -p rscapy-script --example command_inventory
cargo test --locked -p rscapy-sdk --no-default-features --test generic_sdk_tests
cargo test --locked -p rscapy-script --test scapy_offline_tests
cargo test --locked -p rscapy-pcap --test collection_tests
```

The Rust generator reports RScapy registry entries, not upstream declarations. For historical context, the earlier review of Scapy 2.8.0 found 397 Python modules (121 under `layers`, 185 under `contrib`). It yielded 7,044 class, 5,108 method and 663 function declarations. These are **not** distinct user features: methods appear under their defining classes, including private bases. Re-exports, dynamic registration, attributes, special methods, conditional definitions and inherited aliases require separate review. The inventory is a review queue, not evidence of support. No Python dependency is needed to run RScapy.

## Implemented increments

| Area | Available from Rhai | Differences / limits |
| --- | --- | --- |
| 1. Display | `linehexdump(value)`, `linehexdump(value, onlyasc, onlyhex)`, `chexdump(value)` | Return strings like Scapy `dump=True`; no terminal side effects. Booleans for flags. Both true hide both columns. C output above 262144 bytes is rejected. |
| 1. Conversion | `repr_hex(value)`, `bytes_hex(value)`, `hex_bytes(text_or_blob)` | Lowercase string vs ASCII Blob; strict contiguous pairs; empty input allowed. Source values may be packets, built layer stacks or blobs up to 65535 bytes. Existing `hexstr` formatting is unchanged. |
| 2. Collections | `PacketList([p, q])`, `for p in items`, `items[-1]`, `items.slice(start, end)` | Independent copies; capacity 32. Half-open, clamped slices; `.get()` and `.remove()` still require nonnegative positions. |
| 2. Selection | `items.filter(\|p\| p.haslayer("UDP"))`, `items["IP"]`, `items.filter("TCP")` | Boolean Rhai predicates or protocol names, in original order. `IP`, `Ether`, `Dot1Q` map to `ipv4`, `ethernet`, `vlan`. |
| 2. Projection | `items.getlayer("IP", 0)` | Zero-based occurrence. Returns layer maps with `protocol`, `index`, `offset`, `length`, `fields`, not Python packets. Skips missing layers, propagates decode errors. |
| 2. Reports | `items.nsummary()`, `items.show()`, `items.hexdump()` | Numbered text, not Python callbacks. 4096 bytes per hex dump and 262144 bytes per combined report. |
| 3. Capture input | `rdpcap(path, count)`, `cap[-1]`, `PacketList(cap)` | Explicit prefix 1–32. Omitted count or -1 retains strict collection limits. No implicit truncation. Regular input files up to 64 MiB. Packet copies retain wire length, timestamp and link type. Conversion fails at the first undecodable record. |
| 4. Packet access | `pkt[0]`, `pkt["IP"]`, `pkt.firstlayer()`, `pkt.lastlayer()`, `pkt.getfieldval("dport")`, `pkt.layers(true)` | Detached maps; missing layers raise a script error. `layers(pkt)` retains its header-only contract. `Raw.load` is a Blob. |

### Packet provenance and navigation

The Rust SDK prelude exposes `PacketDocument` and `PacketMetadata`. A document
owns original and current bytes separately. `from_capture` validates wire length
and microsecond timestamps. `metadata()` carries exact Unix microseconds, optional
wire length and the libpcap link type. `snapshot_with_bytes` preserves the source
and starts an independent revision without copying undo or redo stacks.

In Rhai, `original`, `time`, `time_micros`, `wirelen` and `link_type` are read-only
properties. RScapy intentionally keeps the initial bytes even on constructed
packets and copies, rather than returning an empty `original` like Scapy 2.8.0
can do. In particular, `reset()` on an edited packet inserted into a list now
returns to the original source bytes, not the revision at insertion.

`Packet::payload_of(index)` and `Packet::underlayer(index)` navigate adjacent
layers, including nonempty Raw data, without changing `Packet.payload` in Rust.
Rhai `pkt.payload` is shorthand for `pkt.payload_of(0)`. Neighbors are detached
snapshots, not Python objects with mutable parent pointers.

### Assembly preview

`Packet::show2()` encodes with the standard catalog and default wire policy,
then inspects the resulting bytes. It returns RScapy's text report, not a Python
object. Rhai accepts packets and layer stacks. Preview does not commit automatic
values or modify edit history. Explicit field values remain explicit. Use `show()`
to inspect the original captured bytes, including any trailing data. Custom bindings
and protocols without a standard encoder are outside the scope of `show2()`.

### Packet formatting and read aliases

`Packet::sprintf` and Rhai `pkt.sprintf(template)` share a Rust implementation.
Supported: `%field%`, `%Layer.field%`, one-based `%Layer:2.field%`, raw `r`,
`s`, unsigned `d`/`x`/`X`, width, left alignment, zero padding, escaped delimiters
and nested positive/negative layer conditions. Missing values render as `??`.
Templates are limited to 8192 bytes, nesting to 16, width to 1024 and output to
65536 bytes. No Python expressions, timestamp formatting, floating-point formats,
service database lookup or full symbolic enumeration rendering. Ports are numeric.

Read aliases such as `IP.len`, `IP.proto`, `UDP.chksum`, `IPv6.hlim`, `TCP.dataofs`
and `Dot1Q.vlan` work in formatting and typed field readers. Map keys and editing
APIs retain native names. Unqualified `getfieldval` prefers an existing exact
field anywhere in the packet before trying aliases, preserving custom schemas.

## Pending increments

These are areas to review, not promises that every upstream API is appropriate or missing.

1. `plist`, `sessions`: offline grouping, tabular reports, payload and padding views, data exports.
2. `packet`, `fields`, `base_classes`: compare field defaults, enum formatting, nested layers, bindings, copy semantics and decode/encode round trips.
3. `utils`, `utils6`, `compat`: streaming PCAP/PCAPNG readers, interface metadata, timestamp precision, text import and address conversions.
4. `layers`: compare existing protocol decoders first, then prioritize missing offline file formats and protocol families with synthetic fixtures.
5. `asn1`, `cbor`, `contrib`: bounded codecs, optional extensions and dependency review per module. Treat untrusted inputs as data only.
6. `main`, `config`, `themes`, `tools`: interactive discovery, configuration, local visualization, SDK documentation and CLI/TUI parity.
7. `arch`, `interfaces`, `route`, `supersocket`, `sendrecv`, `automaton`, `pipetool`: separate portable offline abstractions and defensive diagnostics from platform-specific behavior. No live behavior is enabled by these increments. Offensive reconnaissance, credential attacks, exploitation and evasion are out of scope.

For each increment: record the reference version and behavior, map it to an existing Rust component, add synthetic valid/error/limit tests, expose only callable entries in help and completion, and run the workspace quality gates. Preserve current API behavior or document migration before changing it.
