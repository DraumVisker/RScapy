# RScapy handbook

RScapy is a native Rust implementation of selected Scapy workflows, with a Rust SDK, Rhai scripting, a terminal workspace, editable packets and history. Python is not required at runtime. Python Scapy scripts are not directly executable. Version 1.2.0 covers the documented offline workflows; live features remain experimental.

- **Users:** [Install](#install-and-run) → [edit a packet](#build-and-edit-a-packet) → [read a capture](#read-and-write-captures) → [inspect Wi-Fi](#inspect-wi-fi-offline).
- **Developers:** [Rust SDK](#use-the-rust-sdk) → [custom protocol](#extend-the-catalog) → [validation](#validate-a-change).
- **Maintainers:** [1.0 release decision and checklist](development/V1_RELEASE_PLAN.md). Full Scapy parity and a stable extension API are separate milestones.
- **References:** [features by subsystem](development/FEATURES.md), [generated API inventory](development/COMMANDS.md), [Scapy differences](development/SCAPY_COMPATIBILITY.md), [keyboard map](KEYBOARD_SHORTCUTS.md).

## Install and run

With current stable Rust (edition 2024), a C linker, pkg-config and libpcap development files installed, run `cargo install --locked --path crates/rscapy-cli` from a 1.2.0 checkout. Alternatively, when the 1.2.0 packages are available from the registry, install the [application](https://crates.io/crates/rscapy) and open Dracula:

```sh
cargo install rscapy --version '=1.2.0' --locked
rscapy
```

For the separate [Rust SDK](development/SDK_RELEASE_GUIDE.md), use a local path dependency or, when available, run `cargo add rscapy-sdk@=1.2.0` in your Rust project.

The [v1.0.0 GitHub release](https://github.com/DraumVisker/RScapy/releases/tag/v1.0.0) provides a Linux x86-64 glibc binary, source archive and `SHA256SUMS`. Download both archives and the checksum file into one directory and run `sha256sum -c SHA256SUMS` before extraction. The prebuilt binary requires `libpcap.so.0.8`; use Cargo to build locally if your system provides a different ABI. Stable support covers the documented offline workflows. Live capture remains experimental and requires authorization.

To build from the original GitHub release instead:

```sh
cargo install --locked --git https://github.com/DraumVisker/RScapy.git --tag v1.0.0 --bin rscapy rscapy-cli
rscapy --version
rscapy --help
```

The original Git tag calls the application package `rscapy-cli`. The registry package and installed command are both `rscapy`. Run `rscapy` with no arguments to open the Dracula workspace. If the command is not found, add the Cargo installation directory (normally `~/.cargo/bin`) to `PATH`.

**Linux prerequisites:** on Debian or Ubuntu install `build-essential`, `pkg-config`, and `libpcap-dev`; on Arch Linux install `base-devel`, `pkgconf`, and `libpcap`. Cargo installs Rust dependencies, not these system packages. Clippy and rustfmt are needed only for development checks.

**From a local checkout**, use this alternative from the directory containing the workspace `Cargo.toml`:

```sh
cargo install --locked --path crates/rscapy-cli --bin rscapy
rscapy protocol-list
rscapy protocol-info udp
rscapy inspect-pcap fixtures/pcap/analysis-arp.pcap
```

The fixture contains a 42-byte Ethernet/ARP record. This check needs no live capture privileges. The first build may download dependencies. Use `--offline` only with a populated Cargo cache. To uninstall the binary, run `cargo uninstall rscapy-cli`.

## Choose an interface

Use the installed `rscapy` command below. Commands that reference fixtures assume the repository root as the working directory.

In the development build, you can preview a report with `rscapy inspect-unified icmp 08001234abcd0007010203 | head -n 5`. When a downstream reader closes the pipe early, noninteractive commands finish quietly. Invalid input and other output errors still produce a nonzero exit status. In Bash, use `set -o pipefail` to detect failures before the final command in a pipeline.

Closing a pipe does not cancel a running Rhai script or undo its side effects. `script-eval` streams `print` and `debug` messages and checks for write failures when evaluation returns. Rust applications can redirect these messages with `ScriptEngine::on_output`. The final expression value is returned separately by `eval`.

| Command | Use it for |
|---|---|
| `rscapy` | Dracula workspace: editor, console, history, help, inspector and hex view |
| `rscapy tui` | Separate terminal UI, not the default editor |
| `rscapy shell` | Named byte buffers, checksums, edits and saved shell sessions |
| `rscapy workbench` | Interactive offline analysis and edits with history |
| `rscapy script-eval 'api_counts()'` | One Rhai evaluation; separate processes do not share variables |
| `rscapy protocol-list` | Current unified protocol IDs and names |
| `rscapy analysis-help` | Inspection and reporting commands |
| `rscapy builder-help` | Supported construction commands |
| `rscapy advanced-help` / `rscapy unified-help` | Additional CLI operations and syntax |

CLI subcommands, shell commands and Rhai functions are different interfaces. Use `--help` for the CLI and the following for Rhai:

```sh
rscapy script-eval 'ls()'
rscapy script-eval 'ls("Dot11")'
rscapy script-eval 'help("RadioTap")'
```

`ls(packet)` describes the outer protocol's fields, not every layer's current values. Use `packet.show()` for values. `api_counts()` describes the local registry, including incomplete and planned entries. The [command reference](development/COMMANDS.md) lists primary signatures, effects and status; planned entries cannot be called.

### Choose a script view

RScapy 1.2.0 uses native Rhai by default. Launch `rscapy --scapy-views` for Dracula or run this single evaluation:

```sh
rscapy script-eval --scapy-views 'hexstr(hex_bytes("4869"))'
```

The result is `48 69  Hi`. For one packet in a native session, use `pkt.summary("scapy")`, `pkt.show("scapy")` or `pkt.layers("scapy")`. These views do not edit the packet. Use native inspection for unsupported layouts such as IPv4 headers with options. See [view limits](development/SCAPY_COMPATIBILITY.md#opt-in-script-views).

### Dracula in one minute

Press **F1** for the editor, paste a Rhai block below and press **F5**. **F2** focuses the console, **F3** history, **F4** help and **F8** completion. **Ctrl+P** searches commands. Select a packet, then use **F6** for inspection, **Ctrl+T** for the tree, arrows and Enter to expand a layer, and **F7** for hex. **Ctrl+H** toggles colors and **Ctrl+G** limits hex to the selected layer. Resize with Ctrl+arrows, reset with **Ctrl+R**, exit with **F10**. See [all shortcuts](KEYBOARD_SHORTCUTS.md).

## Build and edit a packet

This Rhai example constructs bytes in memory. It sends nothing. Run the entire block together.

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("RScapy")).build();
let draft = packet_draft(pkt);
setfieldval(draft, 0, "ttl", 32);
apply_draft(pkt, draft);
print(pkt.getfieldval("ttl"));
pkt.undo();
pkt.redo();
let items = PacketList([pkt, pkt.copy()]);
print(items.filter("UDP").nsummary());
```

Expect TTL `32` and two 34-byte IPv4/UDP packets with six payload bytes each. `/` composes supported layers; `.build()` encodes them. Index 0 is the outer header. A draft lets you stage changes before applying them. For a supported single field use `pkt.setfieldval(0, "ttl", 10)`. `undo()` and `redo()` navigate bounded edits; `reset()` restores the original. Work on `pkt.copy()` for an independent branch.

With `pkt` and `items` still in scope, try:

```rhai
print(pkt.haslayer("UDP"));
print(pkt.sprintf("%IP.src%{UDP::%r,UDP.dport%}"));
print(pkt.show2());
print(bytes_hex(raw(pkt)));
print(items[-1].show());
print(items.slice(0, 1).nsummary());
```

- `raw(pkt)` is the current byte representation; `pkt.original` is the starting snapshot. `show2()` previews standard encoding on supported stacks without committing it. `sprintf()` implements a subset, not arbitrary Python formatting.
- `getlayer`, `payload_of` and `underlayer` navigate snapshots, not mutable header references. A virtual `Raw` exposes trailing payload without adding a stored header. Read aliases do not guarantee writable field names. Check `ls("ipv4")` before editing.
- `PacketList` holds at most 32 independent packets. Negative indexes count from the end. Use `filter("UDP")` to retain matching packets and `items.getlayer("UDP", 0)` for detached layer maps. `show`, `nsummary` and `hexdump` produce different reports.
- For byte-level work use `hex_bytes`, `bytes_hex`, `linehexdump` and `replace_bytes`. Raw edits can invalidate offsets, lengths and checksums. Reinspect the result; automatic repair only covers supported stacks. In Rust, choose `WirePolicy` deliberately when preserving explicit wire values matters.

## Replay and fragment in memory

In 1.2.0, run this block in the native Rhai editor. The `offline` key supplies the packets; `count` limits accepted records after filtering.

```rhai
let p = (IP(#{ttl: 32, id: 7}) / UDP(9000) / Raw(blob(29, 17))).build();
let q = p.copy();
q.set("IP", "ttl", 20);
let items = PacketList([p, q]);
let selected = sniff(#{offline: items, lfilter: |x| x.get("ttl") == 20, count: 1});
print(selected.length);
let parts = fragment(q, 16);
let rebuilt = defragment(parts);
print(raw(rebuilt[0]) == raw(q));
```

Expect `1` and `true`. The 16-byte limit applies to fragment payload, not the entire frame. The first header keeps all IPv4 options; later headers carry only copy-flagged options plus alignment padding. `defrag(parts)` separates untouched, rebuilt and unresolved packets. If any ECN-capable fragment reports congestion, the rebuilt datagram carries the CE mark. A mix of Not-ECT and ECN-capable fragments stays unresolved. Use exact raw IP datagrams. Ethernet padding is excluded from new fragments and rebuilt datagrams. Keep unrelated captures separate. See [limits and grouping](development/SCAPY_COMPATIBILITY.md#offline-command-examples).

## Read and write captures

Use a trusted working directory and new output filenames. This example reads the first record and exports that **one-record subset**, not the whole input.

```rhai
let cap = rdpcap("fixtures/pcap/analysis-arp.pcap", 1);
let p = cap[0];
print(p.show());
print(PacketList(cap).nsummary());
wrpcap("arp-copy.pcap", cap);
wrpcapng("arp-copy.pcapng", cap);
print(rdpcap("arp-copy.pcapng").length);
```

The last value should be `1`. A capture holds records; a `PacketList` holds decoded copies. Editing `p` does not update `cap`. For a supported edit, explicitly call `cap.replace(0, p)` before export; the record's link type must match. Keep originals and verify exported files by reopening them. Both `CaptureCollection` writers require a single file link type. The lower-level `PcapNgWriter` can describe multiple interfaces; this does not imply mixed-link support in the collection reader.

For multi-interface PCAPNG input, use `wrpcapng("copy.pcapng", cap)` on the original collection in the development build. A prefix starting on interface 1 still exports that packet on interface 1. Classic `wrpcap` refuses nonzero IDs. Collections store microseconds and omit interface options. To retain sub-microsecond intervals when converting a file to classic PCAP, use the separate Rust `rscapy_pcap::writer::convert_to_pcap` converter. Classic PCAP cannot store interface IDs.

- `rdpcap(path)` or count `-1` requests a strict full collection. Files must be regular and at most 64 MiB. More than 32 records fails rather than silently truncating. Counts `1` through `32` request a prefix; `0` is invalid. A prefix does not bypass the file-size limit.
- `cap[-1]` returns the last record as a packet. `PacketList(cap)` can fail at the first undecodable record; inspect individual indexes to isolate it. A larger archive is not the same as a bounded in-memory collection.
- Compare `p.length` (current bytes), `p.wirelen` (reported original length), `p.link_type`, `p.time` and `p.time_micros`. A shorter capture can mean truncation. Local packets may have no wire length or link type (`()`).
- Supported root mappings: Ethernet `1`, raw IP `12`/`101` by version nibble, IPv4 `228`, IPv6 `229`, 802.11 `105`, RadioTap `127`. An unknown link type is not automatically Ethernet.

## Draw packet and conversation graphs

The graph engine works offline. Run these Rhai statements together in the Dracula editor with **F5**:

```rhai
let a = (IP("192.0.2.10","192.0.2.20") / UDP(51000,9000) / Raw("demo")).build();
let b = (IP("192.0.2.20","192.0.2.10") / UDP(9000,51000) / Raw("reply")).build();
let c = (IP("192.0.2.10","192.0.2.30") / UDP(51001,8000) / Raw("demo")).build();
let packets = PacketList([a,b,a,c]);
print(a.graph());
print(packets.conversations());
```

![Directional conversations for the four example packets](../assets/conversations.svg)

`a.graph()` shows IPv4, UDP and Raw with byte offsets and lengths. It does not print payload contents. `packets.conversations()` groups packets `#0` and `#2` and keeps `#1` separate because its direction is reversed. Rows are ordered by first observation, not timestamp. These relationships are not inferred replies, routing paths, or session reconstruction.

Both methods accept `"text"` (default), `"svg"` or `"dot"` and return a string. In Rust, import `rscapy::prelude::*` and use `PacketGraph::layers(&packet)?.svg()` or `PacketGraph::conversations(&packets)?.dot()` with a slice of decoded `Packet` values. In the CLI, redirect output to a new file:

```sh
rscapy graph-packet udp 1388232800080000 svg > layers.svg
rscapy graph-pcap fixtures/pcap/analysis-arp.pcap svg 1 > endpoints.svg
rscapy graph-pcap fixtures/pcap/analysis-arp.pcap dot > endpoints.dot
dot -Tpng endpoints.dot -o endpoints.png
```

Only the final command requires Graphviz. `graph-packet` accepts the hex bytes as one argument; quote spaced hex. `graph-pcap PATH [text|svg|dot] [COUNT]` uses the capture collection limits above. Without `COUNT`, an oversized collection fails instead of silently drawing only its first records. Graphs accept up to 32 packets and 128 headers per packet. Invalid capture records fail with their zero-based index. Decoded packets without a supported endpoint pair count as skipped.

Conversation endpoints prefer IPv4/IPv6 addresses, then IPv4 ARP sender/target addresses, with Ethernet MACs as a fallback. Wi-Fi management and data use transmitter and receiver (`addr2` to `addr1`), not necessarily the ultimate source and destination. TCP and UDP port pairs distinguish separate flows. Treat exported addresses and ports as sensitive.

### Explore charts and export field layouts

With `packets` from the graph example, press **Alt+G** in Dracula and choose **4** for a bidirectional sequence or **9** for packet lengths. **Esc** returns to the editor. For a numeric comparison, run `print(packets.multiplot(["length", "udp.sport"]));`. For rates, use a capture in timestamp order: the example above reuses `a` after `b`, so timestamps can go backwards.

```sh
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap timeline text - 1
rscapy pdfdump udp 1388232800080000 udp-layout.pdf
```

The `-` skips the chart parameter before the record count. The PDF shows field locations, not field values, and requires a new filename. See [offline packet visualization](VISUALIZATION.md) for all views, formats, limits and panel controls.

## Inspect RARP offline

From 1.1.0, the `rarp` layer implements [RFC 903](https://www.rfc-editor.org/rfc/rfc903) packets. Ethernet and VLAN select it with EtherType `0x8035`. In the SDK, append `rarp` to a `PacketDraft` with `push_layer`. The default is an Ethernet/IPv4 reverse request (`operation = 3`); set `operation = 4` for a reverse reply. Specify `htype`, `ptype`, `hlen` and `plen` for other address formats. Supply `sha` and `tha` as hardware address bytes and `spa` and `tpa` as protocol address bytes. The two protocol addresses are undefined in a request; conversation graphs use Ethernet hardware addresses instead.

Render a synthetic request from hardware address `02:00:00:00:00:01` without network access:

```sh
rscapy graph-packet rarp 00010800060400030200000000010000000002000000000100000000 svg > rarp.svg
```

Strict decoding checks address widths and accepts operations 1 and 2 for ARP compatibility as specified in RFC 903. Permissive decoding retains unknown operation values in complete headers. RARP has no protocol checksum. This packet codec does not implement a live address server, client timeouts or retransmission.

## Inspect Wi-Fi offline

Start with a synthetic ten-byte ACK control frame, then the same frame prefixed with a minimal eight-byte RadioTap header:

```sh
rscapy inspect-unified dot11 d4000000020000000001
rscapy inspect-unified radiotap 0000080000000000d4000000020000000001
```

Expect Dot11 type `1`, subtype `13`, receiver `02:00:00:00:00:01`. In the second example the MAC header starts at byte 8. For an authorized saved capture, substitute its actual path:

```rhai
let cap = rdpcap("wifi.pcapng", 1);
let frame = cap[0];
print(frame.link_type);
print(frame.haslayer("Dot11"));
print(frame.show());
```

Link type `105` begins at `dot11`; `127` begins at `radiotap`. A capture made through a Wi-Fi adapter may still contain Ethernet records, in which case the missing radio headers cannot be recovered from those bytes.

**Unreleased passive decoder:** Four association and reassociation codecs bring the standard registry to 28 entries (24 in 1.2.0). Requests expose capabilities and listen interval; reassociation requests also identify the current AP. Responses expose status, the raw association word (`AID_raw`) and the masked ID (`AID`).

Probe requests have no fixed parameters: `dot11elt` layers follow `dot11` directly. Beacons and probe responses carry a timestamp, beacon interval and capabilities before their elements. Inspect repeated elements for SSID, encoded rates, DS channel, vendor OUI or extension ID. Unknown element bytes remain available in `info`.

RadioTap v0 decoding accounts for alignment and extended presence maps. It exposes selected timestamps, signal, noise, antenna, rate and frequency fields. `Channel` is derived only for recognized frequencies. The decoder preserves uninterpreted radio argument tails in `notdecoded`. Inspection maps the advertised FCS to the last four bytes, not the radio header. `BadFCS` reports a capture flag; the decoder does not recompute the CRC.

### Synthetic offline comparison

TShark 5.0.1, tcpdump 4.99.7 and Scapy CLI 2.8.0 identified the same six synthetic management frames as RScapy: association, reassociation and probe requests and responses. The [Wi-Fi regression vectors](../crates/rscapy-packet/tests/wifi_tests.rs) use equivalent bytes and check field positions and malformed input.

| Fixture field | RScapy | External observation |
| --- | --- | --- |
| Rate | `12` in 500 kbit/s units | All three tools: 6 Mb/s |
| Frequency, signal, antenna | 2412 MHz, −40 dBm, antenna 2 | TShark and tcpdump: same values |
| Association response bytes `07 c0` | `AID_raw = 0xc007`, `AID = 7` | TShark and tcpdump: ID 7 |
| Captured FCS | `0x12345678` | TShark: `0x12345678`; Scapy: `305419896` |

These comparisons cover only the six synthetic frames. Selected control and data layouts support three or four addresses where applicable, QoS and optional HT control. Protected payloads remain opaque. Wi-Fi encoding, decryption and complete 802.11 coverage are not supported. No live hardware was tested.

## Use the Rust SDK

Add the `rscapy-sdk` package and import its library as `rscapy`. In a separate Cargo project's dependency table, adjust the relative path to your checkout:

```toml
[dependencies]
rscapy-sdk = { path = "../RScapy/crates/rscapy", default-features = false }
```

This selects the minimal offline SDK. Defaults enable `network-io` (native backends), `pcap` (capture files), `sessions` (flow tracking/reassembly) and `scripting` (Rhai, also enables network I/O dependencies). Add `features = ["pcap"]` inside the dependency entry for capture files alone. Building a feature does not grant OS permissions.

```rust
use rscapy::prelude::*;

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let catalog = Catalog::standard()?;
    let ack = [0xd4, 0, 0, 0, 2, 0, 0, 0, 0, 1];
    let packet = catalog.decode("dot11", &ack)?;
    assert_eq!(packet.getfieldval("subtype"), Some(FieldValue::Unsigned(13)));
    Ok(())
}
```

For construction, run the [complete offline example](../crates/rscapy/examples/offline_packet.rs):

```sh
cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet
cargo doc --locked -p rscapy-sdk --all-features --no-deps
```

The example creates typed `Fields`, pushes IPv4 and UDP into a `PacketDraft`, sets a payload and builds using `WirePolicy::default()`. Expect 38 bytes with UDP at offset 20, length 8. Open `target/doc/rscapy/index.html` for the local API. Use `Packet::from_bytes` for standard decoding and the configured catalog for local extensions. `PacketDocument` separates original bytes and metadata from edits.

## Extend the catalog

Run [custom_protocol.rs](../crates/rscapy/examples/custom_protocol.rs) unchanged first. It uses only `rscapy::prelude::*` and requires no capture or networking feature.

```sh
cargo run --locked -p rscapy-sdk --no-default-features --example custom_protocol
```

Expected: `sample: round trip OK, value=42`. Use the example as the starting point for your own consumer's `src/main.rs`.

1. **Specify the wire contract.** `sample` is exactly `[kind, value]`, two unsigned bytes and no payload. Choose a unique stable `ProtocolId` and document valid lengths, byte order, optional sections and trailing data before coding.
2. **Describe fields.** Store `ProtocolMetadata` and return a reference from `metadata()`. Match names, types, required flags and bit widths to the wire format. Use field schemas and constraints for richer validation and expose accurate spans for highlighting. Metadata alone does not implement a codec.
3. **Decode defensively.** Check `ResourceLimits` before allocating or walking the input. The example uses a two-byte slice pattern and returns `InvalidLength` otherwise. Return typed `Fields`, `consumed: 2` and `next: None`. A layered protocol must consume the correct header length, not swallow its child. Use the optional trailer contract only for verified trailing bytes.
4. **Encode explicitly.** Reject payload for this fixed layout. Require both unsigned fields and checked `u8` conversions; reject overflow instead of truncating. For a read-only protocol, surface unsupported encoding, not fabricated bytes.
5. **Register and test with the same catalog.** The essential sequence inside the example is:

```rust
let mut catalog = Catalog::standard()?;
catalog.register(Sample::new()?)?;
let packet = catalog.decode("sample", &[1, 42])?;
assert_eq!(packet.getfieldval("value"), Some(FieldValue::Unsigned(42)));
assert_eq!(catalog.encode(&packet, WirePolicy::default())?.bytes(), &[1, 42]);
```

6. **Bind only when appropriate.** Direct decoding needs no parent. For UDP, register the target first and use `Catalog::bind_udp` with a `UdpBinding` specifying source, destination or both. See [binding tests](../crates/rscapy-packet/tests/protocol_foundation_tests.rs). Use `LayerBindings` for field-based dispatch. TCP segments are not necessarily messages; frame complete data before application decoding.
7. **Prove behavior.** Test short and oversized inputs, wrong field types, overflow, unknown data, collisions, isolation and known-good independent fixtures. Check exact bytes where round trips are promised. Add malformed-capture tests if introducing a link type. See the [protocol development guide](development/PROTOCOL_DEVELOPMENT.md).

### Share a configured catalog

After registering `Sample` in the previous example, configure names and capture roots before freezing the catalog:

```rust
catalog.register_alias("demo", "sample")?;
catalog.bind_link_type(147, "demo")?;
let framework = Framework::new(catalog)?;
let packet = framework.run(|| Packet::from_bytes("demo", &[1, 42]))?;
assert!(packet.haslayer("sample"));
```

`framework.catalog()` provides explicit read access. `Framework::run` selects the snapshot for synchronous operations on the current thread. Wrap the whole workbench or UI session, including inspection, not just initialization. Nested scopes restore the previous selection on return or panic. Use `FrameworkWorkerExt` from the SDK prelude for explicit worker handoff. For ordinary threads, pass a clone and enter its scope there. Returning a future from `run` does not scope subsequent polling. With scripting enabled, `ScriptEngine::with_framework(framework.clone())` selects it for each evaluation.

`Catalog::standard()` always creates a fresh built-in configuration. `Catalog::current()` returns the active shared snapshot, falling back to built-ins. An alias cannot replace a registered ID, a built-in alias or virtual `Raw`. `CaptureCollection::write_pcap` and `write_pcapng` accept standard roots only. To export a registered custom link type, use `capture.write_pcap_with_links(path, framework.catalog().link_types())` or `write_pcapng_with_links`. Rhai `wrpcap` and `wrpcapng` use the active catalog automatically. Link IDs are stored in the file, not the decoder implementations; register the same mapping when reading. This is not a dynamic plugin loader: an independently launched CLI process does not inherit Rust registrations. See the [extension acceptance test](development/V1_RELEASE_PLAN.md#2-prove-a-new-protocol-does-not-require-core-changes).

### Background work with a selected framework

With `rscapy::prelude::*` and the `demo` alias from the example above:

```rust
let worker = framework.spawn_worker(|token| {
    if token.is_cancelled() {
        return Err("cancelled".into());
    }
    let packet = Packet::from_bytes("demo", &[1, 42])?;
    Ok(packet.getfieldval("value"))
})?;
assert_eq!(worker.wait()?, Some(FieldValue::Unsigned(42)));
```

`spawn_worker` returns thread creation errors immediately. `wait()` blocks for the result; use `poll()` instead for nonblocking collection. Cancellation is cooperative: check the token between units of long-running work. A worker panic disconnects its channel rather than returning an ordinary task error.

### Workspace map

| Crate group | Responsibility |
|---|---|
| `rscapy-sdk` | Public SDK facade and prelude |
| `rscapy-core`, `rscapy-fields`, `rscapy-registry` | Shared types, limits, field definitions and protocol contracts |
| `rscapy-packet` | Packet model, catalog, pipeline, standard codecs, drafts and analysis |
| `rscapy-protocols`, `rscapy-contrib` | Extension locations, not complete protocol collections |
| `rscapy-pcap`, `rscapy-io`, `rscapy-session` | Capture files, transport backends and bounded flow/reassembly utilities |
| `rscapy-engine`, `rscapy-script` | Execution infrastructure and Rhai bindings |
| `rscapy-shell`, `rscapy-tui`, `rscapy` | Shell state, terminal interfaces and executable |
| `xtask` | Development tooling |

Implement behavior once in Rust, then expose it to scripting and interfaces. Avoid writing a second parser in the CLI or TUI.

## Validate a change

Run focused checks first, then the full suite. CI also runs each single feature separately; see the [workflow](../.github/workflows/rscapy-ci.yml).

```sh
cargo test --locked -p rscapy-packet --test wifi_tests
cargo test --locked -p rscapy-script --test scapy_offline_tests
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo test --locked -p rscapy-sdk --no-default-features
cargo test --locked -p rscapy-sdk --no-default-features --features network-io
cargo test --locked -p rscapy-sdk --no-default-features --features pcap
cargo test --locked -p rscapy-sdk --no-default-features --features sessions
cargo test --locked -p rscapy-sdk --no-default-features --features scripting
cargo test --locked -p rscapy-sdk --all-features
cargo build --locked --workspace --release
```

Run both SDK examples above. After caching workspace dependencies, `cargo xtask check-downstream` builds and runs the extension from a temporary independent Cargo project in both minimal and scripting configurations. See [offline benchmark instructions](development/BENCHMARKS.md) for a separate performance check. If public API inventory entries change, regenerate the Markdown from the registry, review the diff and include it with the change:

```sh
cargo run --locked --quiet -p rscapy-script --example command_inventory > target/commands.md && cp target/commands.md docs/development/COMMANDS.md
```

## Troubleshooting and safety

| Symptom | First check |
|---|---|
| Missing `pcap` at link time | Install the native development package, or use the minimal SDK for offline packet work. |
| Cargo cannot resolve offline | Populate the dependency cache using a trusted connection and the lockfile. Do not delete the lockfile to bypass the error. |
| Unknown function or protocol | Check the correct interface, `ls()`, API status, feature flags and whether you used the catalog that registered it. |
| Capture rejected | Check regular-file size, record count, root link type, truncation and the failing record index. Use an explicit small prefix. |
| Unexpected edited bytes | Compare original and current bytes, inspect the wire policy, undo and retry using a structured draft. |
| Terminal shortcuts intercepted | Check terminal key bindings. Ctrl+Shift+B is an alternative to Ctrl+Shift+C for the dashboard. |

Work as a regular user. Offline analysis does not require network authorization. Use only authorized data, treat captures as sensitive, review scripts before running them and never commit private traffic or credentials. Resource limits do not make untrusted scripts safe. Live backends have separate OS and application permissions. Hiding or pausing a dashboard does **not** stop capture; Ctrl+X stops it. See [workspace and capture operations](USER_GUIDE.md) and [security reporting](SECURITY.md).

For releases, follow the [1.0 plan](development/V1_RELEASE_PLAN.md). A successful build, a GitHub prerelease, a stable API promise and crates.io distribution are four different decisions.

## Workspace configuration and passive wireless inventory (development)

Use `rscapy conf`, `rscapy conf help snaplen`, `rscapy conf search capture` and `rscapy conf profiles` to inspect settings. `rscapy conf switch lab` selects or creates a profile and `rscapy conf set snaplen 4096` persists a change. The separate `--profile PATH` option loads protocol definitions. In Dracula, **Alt+C** opens [settings](KEYBOARD_SHORTCUTS.md#workspace-settings-and-numbered-keys).

The development build exposes nine writable settings: `iface`, `filter`, `snaplen`, `timeout_ms`, `monitor`, `autosave`, `history_limit`, `verbose` and `theme`. `monitor` applies only to the current session. The seven read-only properties are `version`, `ifaces`, `layers`, `commands`, `route`, `route6` and `wireless`. `conf.commands` describes the local callable registry. The interface and route properties return local observations as strings. Check the [command inventory](development/COMMANDS.md) for individual API contracts and partial implementations.

```rhai
print(conf.help("snaplen"));
conf.snaplen = 4096;
print(conf.diff());
conf.save();
```

`rscapy conf reset` restores the active profile's defaults. When `conf set`, `conf reset` or `conf switch` changes a valid configuration on disk, `config.toml.bak` retains the previous file, even with autosave enabled. Repeating an unchanged command does not rotate the backup. If startup recovered from the backup, `conf set`, `conf reset` or `conf switch` can repair the primary file without replacing the backup. Read-only commands leave both files untouched.

In the development build, an explicit `conf.save()` with unchanged settings also preserves the existing primary and backup, including comments. It still checks the lock and rejects conflicting disk changes. A first save, schema migration or recovery can write the primary even if you have made no edits.

The CLI and interactive runtime use `rscapy/config.toml` under an absolute `XDG_CONFIG_HOME`, otherwise `~/.config`. Without either absolute home, startup settings are temporary and saving fails. A default embedded script engine uses an in-memory store. Keep the directory private: settings can include interface names and filters. Files are limited to 64 KiB and 32 profiles. Save explicitly unless autosave is enabled. Resolve writer conflicts before retrying. `conf.monitor` is session-only. Settings never grant network permission.

`rscapy wireless-info` reports local inventory on Linux, not a scan of nearby networks. `monitor-capture --authorized IFACE COUNT NEW.pcapng` is an experimental CLI subcommand for a designated, already configured monitor interface in an authorized lab only. It requires capture permission and a supported 802.11 or Radiotap link. It does not configure the adapter. Hardware acceptance remains pending. Offline fixtures do not establish live reliability.
