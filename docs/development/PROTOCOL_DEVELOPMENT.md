# RScapy Protocol Development Kit

## Design objective

Adding a new protocol should primarily require a
protocol implementation, registration, bindings,
fixtures and tests.

CLI and TUI must not contain protocol-specific
packet parsing logic.

## Protocol contract

Every standard or contributed protocol should
implement the shared Protocol trait.

Required responsibilities:

- Define protocol identity and field metadata.
- Decode bounded byte input.
- Encode fields and payload.
- Preserve unknown wire information where possible.
- Report malformed input without panicking.
- Enforce resource limits.
- Support explicit user-selected field values.

Optional responsibilities include field spans,
context-aware encoding and semantic explanations.

## Catalog

Catalog::standard provides the standard registry,
resource limits and shared packet pipeline.

Catalog::register accepts new Protocol implementations.

Catalog::bind_udp adds instance-specific application
protocol bindings without changing the parser.

Prefer `Catalog::bind_layer(parent, field, value, child)` for checked field-based dispatch. It resolves aliases, requires registered endpoints and a public field accepting the unsigned selector, and rejects duplicate keys without overwriting. `LayerBindings::bind` remains the lower-level replacement API.

When a decoder supplies no explicit next protocol, matching unsigned fields can select the child. In automatic `PacketDraft` construction a unique matching binding fills a missing or `Auto` selector on the working copy. A matching explicit number disambiguates alternatives. Conflicting or ambiguous selectors fail rather than selecting by insertion order. Manual builds do not infer selectors. These rules do not override the supported-stack restrictions of built-in normalization.

Draft insertion, replacement and field assignment, and `Catalog::set_field` validate supplied public values against metadata before committing. Fixed byte and address fields use the declared size rounded up to whole bytes. Text limits count UTF-8 bytes. `Auto` defers resolution, and custom kinds, required fields and cross-field semantics remain the codec's responsibility. Existing decoded packets are not revalidated as fresh user input.

## Adding a protocol

1. Read the protocol specification.
2. Define its wire format and metadata.
3. Implement Protocol::decode.
4. Implement Protocol::encode.
5. Register the protocol.
6. Add the appropriate layer binding.
7. Add known-good packet fixtures.
8. Add malformed and truncated fixtures.
9. Add encode/decode regression tests.
10. Run all workspace quality gates.

## Acceptance requirements

- No unsafe Rust in protocol parsers.
- No unchecked input-dependent memory access.
- No unbounded recursion.
- No automatic live network transmission.
- Valid and malformed inputs are distinguished.
- Unknown fields are preserved where supported.
- All existing regression tests continue to pass.

## Remaining engine limitations

General dynamic TCP application classification,
complete transport checksum regeneration,
protocol-aware session reassembly, automatic layer
dependency updates, complete lossless round trips,
and full UI integration still require development.

RScapy 1.0.0 uses protocol contract 1. Experimental extensions are not covered by the stable offline contract.

## Atomic extensions and profiles

This standalone SDK example defines a one-byte header. The second byte remains payload.

```rust
use rscapy::prelude::*;

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut catalog = Catalog::standard()?;
    let codec = FixedProtocol::new(ProtocolMetadata {
        id: ProtocolId::new("sample_fixed")?,
        name: "Sample header".into(),
        description: "One byte followed by opaque data".into(),
        references: vec![],
        fields: vec![FieldMetadata {
            name: "kind".into(), kind: FieldKind::Unsigned,
            bit_width: Some(8), required: true, description: "Message kind".into(),
        }],
    })?;
    catalog.install(ProtocolExtension::new(codec).alias("demo").link_type(147))?;
    let packet = catalog.try_decode("demo", &[42, 99])?;
    assert_eq!(packet.getfieldval("kind"), Some(FieldValue::Unsigned(42)));
    assert_eq!(catalog.try_encode(&packet, WirePolicy::default())?.bytes(), &[42, 99]);
    println!("{}", catalog.protocol_info("demo")?.describe());
    Ok(())
}
```

Fields are sequential, most significant bit first. Use unsigned integers (1–128 bits), one-bit booleans or byte arrays (positive multiples of eight bits). The complete header must occupy whole bytes. Missing optional fields occupy zero-filled slots; decoding reads those slots as values. Use a custom `Protocol` for variable lengths or conditional layouts.

Chain `.layer("udp", "dport", 9000)` for an unsigned selector, `.udp(None, Some(9001))` for an application probe, or `.dependencies(graph)` for one checked dependency graph. Duplicate mappings, invalid selectors and incompatible codecs reject the entire installation. UDP probes try the built-in candidate first, then matching registrations in insertion order. A successful probe must consume the entire application payload.

Create `Framework::new(catalog)` after installation. Existing snapshots are unchanged. Within the configured framework, the generic inspector uses the declared fields and available spans. Rhai supports `help("demo")`, `ls("demo")`, `protocol_info("demo")` and `packet_hex("demo", "2a63")`; registration does not generate a named constructor.

### Load local mappings

With the installed `rscapy` on PATH, create a new UTF-8 file using literal tab separators:

```sh
printf 'rscapy-profile\t1\nalias\tlocal_udp\tudp\n' > local.tsv
rscapy --profile local.tsv protocol-info local_udp
rscapy --profile local.tsv script-eval 'protocol_info("local_udp")'
```

Look for `Alias: local_udp` and `Encoding: yes`. Without the leading option the next invocation uses the default catalog. Omit the command after the path to open the workspace. No file is loaded implicitly.

`Catalog::export_profile()` returns mapping text. Register the target codecs in a fresh catalog before calling `apply_profile(&text)`. The merge is atomic. Version 1 accepts `alias name target`, `link number target`, `layer parent field value child` and `udp source destination protocol` (use tabs between columns and `*` for one wildcard port). Numeric columns are decimal. UDP order is preserved. Limits: 1 MiB total, 8,192 records after the header and 1,024 bytes per record excluding line endings. Profiles cannot load Rust code, dependency functions or resource policies.

## Protocol scaffolding

    cargo xtask new-protocol example

Templates are maintained separately under scripts/templates.

Generated modules are incomplete development drafts.

Implement the wire format, metadata, decoding, encoding,
validation and actual tests before registering the protocol.

## Packet lifecycle integration

Protocol implementations should preserve accurate
consumed lengths and field metadata.

The shared packet lifecycle uses decoded layer offsets
for raw insertion and removal operations.

Application decoders must not assume that one TCP
segment contains a complete application message.

Use explicit framing and bounded stream buffering.

## TCP application protocol development

TCP application decoders must not assume packet
boundaries are application message boundaries.

Use the TCP session primitives to reconstruct
contiguous direction-specific data.

Implement a protocol-specific framing contract.

Pass only complete application messages to the
registered protocol decoder.

LengthPrefixedFramer provides a bounded two-byte
length-prefixed framing implementation suitable
for initial DNS-over-TCP development.

See architecture/TCP_SESSION_ENGINE.md.

## Protocol dependency registration

Protocol-specific dependency rules can use the
shared DependencyGraph.

Declare input dependencies, output field identifiers,
bit widths and computation functions.

Use explicit field origins to distinguish user
overrides from automatically derived values.

Test dependency cycles, missing inputs, overflow,
transactional failures and wire preservation.

### Registering an extension graph

For an already registered extension with a 16-bit unsigned `size` field, the following rule counts encoded child bytes plus trailing payload (not the parent header). Use `rscapy::prelude::*` and a function returning `std::result::Result<(), String>`.

```rust
let mut rules = DependencyGraph::default();
rules.register(DependencyRule::new("size", vec![], 16, |_, inner| {
    Ok(inner.len() as u128)
}))?;
catalog.register_dependencies("my_extension", rules)?;
```

Register one nonempty graph per protocol before creating `Framework`. The catalog validates names, numeric widths, and cycles before installation. Computations run from the innermost layer out during automatic `Catalog::encode` and `PacketDraft::build`. Dependencies refer to unsigned fields on the same layer. The callback sees the already encoded child, not unresolved ancestor fields. Declare all required inputs; missing dependencies are errors.

An existing unsigned target is explicit, including a decoded value. To recompute it after a payload edit, set it to `FieldValue::Auto`. Resolution is temporary and does not modify the source packet or draft. Manual and raw policies bypass graph evaluation. Direct low-level pipelines do not inherit catalog rules. Built-in IP normalization remains separate; do not rely on extension rules to override its repairs.

See the [SDK tests](../../crates/rscapy/tests/sdk_tests.rs) for nested encoding, binding collisions, rollback, and overflow cases.
