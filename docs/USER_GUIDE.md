
# RScapy User Guide

## Introduction

RScapy is a native Rust packet manipulation framework.

The Dracula workspace provides a script editor,
console, command history, protocol inspector,
hexadecimal viewer and live capture dashboard.

## Installation

From the workspace root, install the CLI with Cargo. See the [handbook](RSCAPY_HANDBOOK.md#install-and-run) for dependencies and installation without a checkout. Add Cargo's binary directory (normally `~/.cargo/bin`) to `PATH`.

    cargo install --locked --path crates/rscapy-cli --bin rscapy
    rscapy --version
    rscapy inspect-pcap fixtures/pcap/analysis-arp.pcap
    rscapy

The fixture contains one 42-byte Ethernet/ARP record. These steps require no live network permission.

## Capture permissions on Linux

Use a regular account. Only grant capabilities to a trusted executable for explicitly authorized live work. `CAP_NET_RAW` also permits transmission. See [Linux live-capture permissions](README.md#linux-live-capture-permissions) for verification and removal. Replacing the executable may remove its capabilities. F12 does not change OS permissions.

## Script editor

F5 executes the current script.

F8 opens API completion.

Ctrl+P opens the searchable command palette.

## Packet construction

    let pkt = (
        IP("192.0.2.1","192.0.2.2")
        / UDP(49152,9000)
        / Raw("RScapy")
    ).build();

    print(pkt.show());

## Generic packet editing

    let draft = packet_draft(pkt);

    setfieldval(draft,0,"ttl",32);

    apply_draft(pkt,draft);

    print(pkt.undo());

## Protocol inspection

Ctrl+T opens the expandable protocol tree.

Up and Down select a layer.

Enter expands or collapses the selected layer.

Ctrl+H toggles protocol-aware hexadecimal colors.

Ctrl+G toggles selected-layer hexadecimal output.

## Continuous live capture

1. Open settings using Ctrl+Shift+S.
2. Select an interface using Up and Down.
3. Press Tab to select the BPF filter field.
4. Enter a BPF filter restricted to the authorized traffic. An empty filter accepts all delivered frames.
5. Press Tab to select the output PCAPNG filename.
6. Press F12 to grant one-shot network permission.
7. Press Enter to start capture.

The capture worker runs independently of the editor.

Ctrl+Shift+B switches between foreground and background.

Ctrl+Shift+C also toggles the dashboard.

Some terminal emulators intercept Ctrl+Shift+C.

Ctrl+X stops capture.

Space pauses only the displayed table.

Enter displays the selected packet raw preview and
attempts structured inspection.

## Capture counters

RX: Frames delivered to the application.

Saved: Frames successfully written to the archive.

Truncated: Frames with fewer captured bytes than
their original reported wire length.

Drops: Kernel-reported capture drops when available.

LIVE FG: Foreground capture.

LIVE BG: Background capture.

## Retention and privacy

The recorder writes saved records to PCAPNG. Compare received and saved counts, and check drops and errors before relying on an archive.

Only the latest 512 records are cached for display.

Older records remain in the capture file.

Malformed and unrecognized protocol content is not
rejected by a decoder before saving.

The configured snapshot length is 262144 bytes.

Original and captured lengths are recorded separately.

Capture files are never automatically deleted.

A storage error terminates capture and is reported.

The operator must monitor available disk capacity.

No libpcap application can guarantee loss-free
acquisition under every hardware and traffic condition.

Capture files may contain confidential information.

## Existing capture files

The existing rdpcap and capture collection APIs
remain available with their original resource limits.

They are separate from continuous capture storage.

## Offline packet lists and byte conversion

In the Rhai editor, or following `eval` in the shell:

```rhai
let b = hex_bytes("486900FF");
print(linehexdump(b));              // 48 69 00 FF  Hi..
print(chexdump(b));                 // 0x48, 0x69, 0x00, 0xff
print(repr_hex(b));                 // 486900ff
print(hex_bytes(bytes_hex(b)) == b);

let p = (IP("192.0.2.1", "192.0.2.2") / UDP(49152, 9000) / Raw("Hi")).build();
let packets = PacketList([p]);
print(packets["UDP"].nsummary());
print(packets.filter(|item| item.haslayer("IP")).length);
print(packets.getlayer("IP")[0].fields.ttl);
print(packets[-1].summary());
print(p.show2()); // Reassemble and inspect without changing the packet or undo history.
print(p.sprintf("%IP.src%{UDP::%r,UDP.sport%} -> %IP.dst%{UDP::%r,UDP.dport%}"));
// 192.0.2.1:49152 -> 192.0.2.2:9000
```

`sprintf` substitutes packet fields without modifying the packet. Use `%IP.proto%`
for the protocol label and `%r,IP.proto%` for the number. `{UDP:...}` emits its
contents only when UDP is present; `{!UDP:...}` reverses the condition. Missing
fields render as `??`. Use `%%`, `%(` and `%)` for literal `%`, `{` and `}`.

For an existing file, `let cap = rdpcap("example.pcapng", 10);` reads up to
10 records. `PacketList(cap)` decodes independent copies with their source
metadata. If a record cannot be decoded, the error identifies its zero-based
position; `cap` stays usable.

```rhai
let item = cap[0];
print(item.time_micros);  // exact Unix timestamp, in microseconds
print(item.wirelen);      // reported wire length, even for a truncated capture
print(item.original.len()); // bytes actually stored before editing
print(item.length);       // bytes in the current revision
print(item.link_type);    // libpcap data link identifier
```

`item.time` is Unix seconds as a float. For locally built packets the timestamp
is creation time, `wirelen` and `link_type` are `()`, and `original` is the
initial serialized packet. `reset()` restores those original bytes, including
on a list snapshot or a packet returned by `replace_bytes`. List insertion and
byte-edit helpers start fresh undo histories; `copy()` duplicates the history.

For an IP/UDP/Raw packet, `p.payload` returns a UDP snapshot,
`p.payload_of(1)` returns Raw, and `p.underlayer(1)` returns IP. The indexes
are zero-based. Missing neighbors return `()`; negative indexes are errors.

See the [Scapy compatibility tracker](development/SCAPY_COMPATIBILITY.md)
for limits, intentional differences and pending work.

## SDK

    cargo run --locked -p rscapy-sdk --no-default-features --example offline_packet

The offline SDK does not require the terminal UI.

## API discovery

    print(api_inventory());
    print(api_counts());

See the [cookbook](wiki/Cookbook.md) for offline scripts and the [command inventory](development/COMMANDS.md) for availability.

## Troubleshooting

If capture reports a raw socket permission error,
check the executable capabilities.

If a capture output already exists, choose another
filename. Existing archives are not overwritten.

If structured inspection fails, raw bytes remain
available in the archive.

## License

MIT OR Apache-2.0.
