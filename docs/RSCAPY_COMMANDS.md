# RScapy Command Reference

These examples target RScapy 1.2.0 unless marked as development features. Live networking remains experimental.

Use `rscapy shell` for the named byte buffers below. Rhai examples belong in the default `rscapy` workspace, not the shell. See the [handbook](RSCAPY_HANDBOOK.md#choose-an-interface), [current scripting inventory](development/COMMANDS.md) and [keyboard shortcuts](KEYBOARD_SHORTCUTS.md).

## Offline Rhai workflows

Try this in Dracula. No interface or network permission is needed:

```rhai
let a = build(IP("192.0.2.1","192.0.2.2")/UDP(12345,53));
let b = build(IP("192.0.2.2","192.0.2.1")/UDP(53,12345));
let replies = PacketList(b);
sr(a, replies).answered == 1
```

- With a positional `PacketList` of candidates, `sr` (IP) and `srp` (Ethernet) return one `ResponseSet` per request. A batch produces an array in request order. Each request can match the same candidate independently. `sr1` and `srp1` return the first match or `()`. `srloop` and `srploop` take one request and an array of 1–32 candidate lists.
- `sendpfast(frames)` copies an Ethernet list through memory in order. `bridge_and_sniff(left, right)` alternates simulated forwarding starting on the left, then drains the remainder. Both positional forms return a `PacketList` of at most 32 packets.
- `fuzz(IP()/UDP(9000)/Raw("abc"), 42)` returns a reproducible packet without changing the stack. Omit the seed for a fresh sample. Only omitted defaults vary: IPv4 TTL/ID, IPv6 hop limit, UDP/TCP source port, TCP sequence/window, ICMP ID/sequence and DNS ID.
- `load_layer("udp")` selects a registered layer. `load_contrib("demo", [ ["kind",4], ["code",12] ])` creates local rules for `packet_draft(#{kind:10,code:291}, rules)` or `packet_draft(bytes, rules)`. Assign the result to `rules` first. Use 1–32 unsigned fields of 1–32 bits each, most significant bit first, totaling whole bytes. Both loaders accept an optional final profile string (version 1, up to 8,192 bytes and 32 records). Neither imports executable plugins.

### Offline exchanges and replay

**Development build.** The option maps below accept packets, layer stacks, `PacketList` values and `CaptureCollection` values. Supply the data explicitly. These commands never open an interface or start an external replay tool. Use `rdpcap` first to read a trusted capture.

```rhai
let q = IP("192.0.2.1","192.0.2.2")/UDP(12345,9000);
let a = IP("192.0.2.2","192.0.2.1")/UDP(9000,12345);
let batch = PacketList([build(q),build(q)]);
let r = sr(batch, #{offline:a});
let rounds = srloop(q, #{offline:[PacketList(),a]});
[r.answered.len(), r.unanswered.len(), raw(sr1(q,#{offline:a})) == raw(a), rounds[1].answered.len()]
```

The result is `[1, 1, true, 1]`. The single reply answers the first request. The second request stays in `r.unanswered`.

- `sr` and `srp` consume replies in source order. Each element of `answered` is `[request, reply]`. The other three results are packet lists: `unanswered` requests in input order, `unmatched` candidates, and `invalid` candidates that are truncated, malformed or unsupported by the matcher. A source that cannot be converted to packets fails the call. Invalid requests also fail.
- By default each request gets at most one reply. With `multi:true`, the first matching request can receive additional replies once every matching request has an answer. `sr1` and `srp1` accept exactly one request and return the first valid match or `()`.
- `srloop` and `srploop` return one result map per round. Supply an array of sources or repeat a single source with `count`, for example `srloop(q, #{offline:a,count:2})`. Each round starts fresh. The map form allows 1–32 rounds, at most 32 requests and 32 candidates in total, including repeats.
- IP matching checks reversed addresses and selected UDP ports, TCP acknowledgments or ICMPv4/ICMPv6 echo identifiers and sequences. Ethernet exchanges require matching tag bytes. Ethernet/IPv4 ARP additionally checks request and reply opcodes, reversed protocol addresses and the requester's hardware address. Separate unrelated capture contexts before matching.

```rhai
let a = Ether()/IP("192.0.2.1","192.0.2.2")/UDP(12345,9000);
let b = Ether()/IP("192.0.2.2","192.0.2.1")/UDP(9000,12345);
let bridge = bridge_and_sniff(a,b,#{xfrm21:|p| {p.set(1,"ttl",15); p}});
let exchange = srp(bridge.to_right,#{offline:bridge.to_left});
let replay = sendpfast(bridge.captured,#{pps:3,count:2,parse_results:true});
[exchange.answered.len(), bridge.captured[1].get(1,"ttl"), bridge.to_left[0].get(1,"ttl"), replay.duration_us]
```

The result is `[1, 64, 15, 1000000]`. The bridge retains the original TTL and forwards the edited copy. The four replay frames span one second of virtual time. Export them to a new file with `wrpcapng("replay.pcapng",replay.capture)`.

| Option | Behavior |
|---|---|
| `bridge_and_sniff`: `lfilter`, `count` | Validate up to 32 total input frames, then alternate left and right. `lfilter` must return a boolean. Rejections increment `filtered` and skip forwarding and capture. `count` limits accepted frames (1–32). |
| `xfrm12`, `xfrm21` | Transform a copy going to the right or left. Return an Ethernet packet to forward it, `true` for the original, or `false` or `()` to drop it. `to_right` and `to_left` hold forwarded frames. `dropped` counts transform drops. |
| `store`, `prn`, `stop_filter` | Accepted originals, including transform drops, contribute to `count` and go into `captured` unless `store:false`. `prn` can print a result for each accepted original. A true `stop_filter` result stops after the current frame. |
| `sendpfast`: `pps`, `mbps`, `realtime` | Choose one virtual clock: 1–1,000,000 packets/s, positive integer Mbit/s using cumulative frame bytes, or `realtime:true` for nondecreasing recorded times in a single pass. Microsecond offsets start at zero. Without a clock all offsets are zero. No wall-clock delays occur. |
| `count`, `parse_results` | Repeat the whole input `count` times (default 1, at most 32 output frames, nonempty input). The result is a new single-interface `CaptureCollection`. `parse_results:true` returns `capture`, `count`, `bytes` and `duration_us` (last frame's offset). |

### Viewing trusted inputs in Wireshark

On Linux, `wireshark(path)` requires an exact-path grant. **Development builds** also accept `wireshark(packets)` with a separate in-memory grant and expose both grants in `script-eval`:

```sh
rscapy script-eval --wireshark-packets-once 'wireshark(Ether()/IP("192.0.2.1","192.0.2.2")/UDP(12345,9000)/Raw("Hi"))'
rscapy script-eval --wireshark-file-once replay.pcapng 'wireshark("replay.pcapng")'
```

Run the second command from the directory containing the exported capture. Embedding hosts can call `authorize_wireshark_once(path)` or `authorize_wireshark_packets_once()` on `ScriptEngine` or `InteractiveRuntime` before the next submission. Each grant replaces the previous one. The first call consumes it, including on an input mismatch or error. Unused permission expires when the submission ends. F12 and network permissions are independent.

Only grant access to trusted scripts and data. A packet grant covers any eligible in-memory input the script supplies, including data it reads itself. Use a nonempty collection of up to 32 packets with a single link type, a packet or a layer stack. File input must be a regular `.pcap` or `.pcapng` file of at most 32 MiB. The host checks a private snapshot with libpcap, passes it read-only to `/usr/bin/wireshark` with name resolution disabled and waits for the viewer to close. This requires a graphical session, an unprivileged process with no inherited, permitted, effective or ambient capabilities, `/proc` and anonymous temporary file support in `/tmp`.

## Workspace

- raw NAME HEX
- let NAME HEX
- vars
- glance
- copy SOURCE TARGET
- unset NAME
- length NAME

## Offline binary inspection

- hex NAME
- checksum NAME

## Offline binary editing

- append NAME HEX
- patch NAME OFFSET HEX
- insert NAME OFFSET HEX
- remove NAME OFFSET LENGTH
- resize NAME LENGTH
- xor NAME OFFSET MASK

Offsets are zero-based.
Offsets can be decimal or hexadecimal with 0x prefix.
Raw bytes are preserved without automatic normalization.

## Rhai

- bytes("01 02 03")
- byte_length(packet)
- checksum(packet)
- hex(packet)

## Workbench

- F1 Help
- F2 History
- F3 Glance
- F4 Inspector
- F5 Execute
- F6 Select variable
- F7 Save
- F8 Restore
- F9 Clear editor
- F10 Exit

## Status

Raw editing and command sharing are implemented.
Protocol-specific policy enforcement is not implemented.
No live network transmission is provided by this upgrade.


## IPv6 Extension Inspection

    rscapy inspect-ipv6-ext HEX

Inspect an IPv6 packet beginning at its base header.

Reports extension offsets, lengths, options,
routing fields and fragmentation information.

## Packet Manipulation

See architecture/PACKET_MANIPULATION.md for
available manipulation capabilities, wire policies
and planned features.

## Raw packet manipulation

    rscapy packet-edit HEX OFFSET LENGTH REPLACEMENT_HEX

Offsets are zero-based byte offsets.

Replace:

    rscapy packet-edit 00010203 1 2 aabb

Expected result:

    00aabb03

Insert:

    rscapy packet-edit 00010203 2 0 ff

Expected result:

    0001ff0203

Delete:

    rscapy packet-edit 00010203 1 2 -

Expected result:

    0003

This is an offline raw-byte operation.

It does not automatically recalculate packet
checksums, protocol lengths or dependent fields.

## Packet normalization

    rscapy packet-normalize HEX

Recalculate supported IP lengths and checksums.

## Structured packet editing

    rscapy packet-set HEX LAYER FIELD VALUE

Layer indexes are zero-based.

Values can be decimal or hexadecimal with 0x prefix.

`packet-set` requires a complete IPv4 or IPv6 datagram with a known length.
It preserves any bytes beyond the declared IP boundary without including them
in the repaired lengths or checksums. A truncated datagram is rejected.

## Protocol scaffolding

    cargo xtask new-protocol example

Creates a draft under .local/protocol-drafts.

Generated drafts require actual protocol implementation
and tests before registration.

## Packet comparison

    rscapy packet-compare BEFORE_HEX AFTER_HEX

Reports positional byte differences with bounded output.

## Raw layer removal

    rscapy packet-remove-layer PROTOCOL HEX INDEX

Removes the selected decoded layer byte range.

## Raw layer insertion

    rscapy packet-insert-layer PROTOCOL HEX INDEX INSERT_HEX

Inserts raw bytes before the selected decoded layer.

These layer operations do not automatically repair
protocol dependencies or checksums.

## Rhai packet manipulation

    packet_clone(packet)
    packet_compare(before, after)
    packet_edit_hex(packet, offset, length, replacement)
    packet_set_hex(packet, layer, field, value)
    packet_normalize_hex(packet)
    packet_inspect_unified(protocol, hex)

All these operations are offline.

## Protocol-aware IPv6 extension insertion

    rscapy ipv6-ext-add HEX hop

    rscapy ipv6-ext-add HEX destination

## Protocol-aware IPv6 extension removal

    rscapy ipv6-ext-remove HEX INDEX

Unlike raw layer-range editing, these commands update
supported protocol dependencies automatically.

Indexes refer to extension headers, not all layers.

## Resolve packet dependencies

    rscapy packet-resolve HEX

Optional explicit fields:

    ip-length=N
    ip-checksum=N
    udp-length=N
    udp-checksum=N

Values accept decimal and 0x-prefixed hexadecimal.

The current command supports unfragmented IPv4 UDP
packets with validated options, excluding source routing.

## Interactive packet workbench

    rscapy workbench

    rscapy workbench PROTOCOL HEX

## Noninteractive workbench command

    rscapy workbench-command PROTOCOL HEX COMMAND

Supported commands:

    load PROTOCOL HEX
    show
    hex
    field LAYER NAME
    set LAYER NAME VALUE
    edit OFFSET LENGTH HEX
    insert OFFSET HEX
    remove OFFSET LENGTH
    normalize
    resolve
    extension-add hop
    extension-add destination
    extension-remove INDEX
    compare
    undo
    redo
    reset
    protocols
    history
    help

## Native packet scripting

    rscapy script-eval [--scapy-views] SCRIPT
    rscapy --scapy-views

In 1.2.0, put `--scapy-views` before the quoted Rhai script or use it alone to open Dracula. Native defaults apply without the flag. In development builds, place any [one-shot viewer option](#viewing-trusted-inputs-in-wireshark) after `--scapy-views` and before the script.

    rscapy script-eval --scapy-views 'hexstr(hex_bytes("4869"))'
    rscapy script-eval 'let p = (IP()/UDP(9000)).build(); p.summary("scapy")'

The first command returns `48 69  Hi`. The second selects a view for one call. See [supported views and limits](development/SCAPY_COMPATIBILITY.md#opt-in-script-views).

Native Rhai example:

    let pkt = ipv4_udp(
        "192.0.2.1",
        "192.0.2.2",
        49152,
        9000,
        blob(4, 1)
    );

    print(pkt);
    println(pkt);
    print(pkt.show());

The native scripting environment is currently
separate from the Ratatui workbench.

## Native API discovery

    print(ls());
    print(lsc());
    print(help("send"));
    print(api_counts());
    print(api_inventory());
    print(api_status("send"));

## Packet utilities

    print(hexstr(pkt));
    print(hexdump(pkt));
    let bytes = raw(pkt);
    let other = copy(pkt);
    print(hexdiff(pkt, other));
    print(haslayer(pkt, "ipv4"));
    print(layers(pkt));

## Native layer composition

    let stack = IP(
        "192.0.2.1",
        "192.0.2.2"
    ) / UDP(49152,9000) / Raw("Hello");

    let pkt = stack.build();

    print(pkt.show());

## PacketList

    let packets = PacketList();

    packets.push(pkt);

    print(packets.length);

    print(packets.summary());

    let copy = packets[0];

## Native offline operations

Run these in Rhai after the `pkt` and `packets` examples above:

    print(explore("IP"));
    print(rfc("ipv4"));
    print(packets.slice((), (), -1).nsummary());
    print(packets.getlayer("UDP", #{nb: 1, keep_missing: true}));
    let selected = sniff(#{offline: packets, count: 1});
    sniff_start(#{offline: packets});
    let batch = sniff_collect(0);
    let parts = fragment(pkt, 8);
    let groups = defrag(parts);
    let restored = defragment(parts);

Map-based offline replay completes synchronously. Collect the pending batch once before starting another. `fragment` takes a payload size in multiples of eight (default 1480), not an MTU. It accepts exact IPv4 datagrams, including valid options, optionally under recognized Ethernet/VLAN headers. `groups` contains untouched, rebuilt and unresolved lists in that order. The packet-list limit is 32. See [fragmentation limits](development/SCAPY_COMPATIBILITY.md#offline-command-examples).

## Default interactive environment

    rscapy

F5 executes the current script.
F10 exits.

The existing script-eval, workbench and other
subcommands remain available for automation.

The default TUI uses native packet scripting,
packet composition, PacketList and API discovery.

## Network API

    print(get_if_list());
    print(send_preview(pkt));
    print(send_memory(pkt));

The sendp API requires an Ethernet packet,
a concrete interface and explicit one-shot
TUI permission.

F12 arms or revokes permission.
F5 executes the current submission.

`send` has partial raw IPv4 support. It is not a general Layer 3 backend. Network operations require an authorized environment and appropriate OS permissions.

The default TUI theme is Dracula.

## Offline response matching

    answers(response, request)

    let result = sr_memory(request, candidates);
    print(result.summary());

    let response = sr1_memory(request, candidates);

These operations examine supplied native packets without network I/O. RScapy 1.2.0 matches selected reverse UDP flows, TCP replies with sequence-aware acknowledgment checks and ICMPv4/ICMPv6 echo replies. `sr_memory` separates answered, unmatched and invalid candidates; `sr1_memory` returns the first match or `()`.

## Bounded packet transmission

    protocol_info("ipv4")

    let inspect_target = "reply";

    send(packet)

Live sends require explicit F12 authorization and suitable OS privileges. In 1.2.0, the following alternatives use **only memory**, without opening an interface:

```rhai
let ip = IP()/UDP(9000)/Raw("Hi");
let frame = Ether()/IP()/UDP(9000)/Raw(blob(32));
print(send(ip, #{memory:true}));
print(sendp(frame, #{memory:true}));
print(send_async(ip.build(), #{memory:true}));
```

`sendp_async(frame, #{memory:true})` is the corresponding Ethernet worker. Poll `send_status()` until it is no longer `Pending` before submitting another background send. A completed report is consumed once. The only accepted options map is `#{memory:true}`. Invalid maps never select a live backend. Both modes accept a built packet or a complete stack and reject truncated captures. Each call processes one unfragmented unicast IPv4 datagram or one Ethernet frame, not a batch. A live acceptance report does not imply delivery.

Do not arm the network for offline tests.

## Additional offline commands

```rhai
let arp = (Ether()/ARP("192.0.2.9")).build();
let echo = (IP()/ICMP(#{id:42, seq:1})/Raw("abc")).build();
let query = (IP()/UDP()/DNS(#{qname:"example.org", qtype:28})).build();
let p = (IP()/UDP(9000)/Raw("Hi")).build();
p.add_payload("!");
p.undo();
let parts = fragment6((IPv6()/UDP(9000)/Raw(blob(1500))).build(), 1280, 42);
```

- `ARP()` accepts a target IPv4 address or a map (`op` 1 or 2, `hwsrc`, `hwdst`, `psrc`, `pdst`). It does not resolve addresses. Only Ethernet/IPv4 is supported.
- `ICMP()` accepts a type or map (`type` 8 or 0, `code` 0, `id`, `seq`). Only IPv4 echo requests and replies are constructed.
- `DNS()` accepts an ASCII name or a map (`qname`, numeric `qtype`, `id`, Boolean `rd`). One Internet-class question, no response records, EDNS or TCP framing.
- `add_payload(packet_or_draft, data)` appends a blob or UTF-8 string. Supported structured packet edits update lengths and checksums, preserve link padding and support undo. Invalid or truncated inputs fail. Maximum wire size: 65,535 bytes.
- `fragment6(packet [, mtu [, id]])` uses an IPv6 MTU (default 1280, excludes Ethernet/VLAN) and a 32-bit identification (process counter if omitted). At most 32 fragments; supports UDP, TCP and ICMPv6 echo with selected extension headers. Active routing, existing fragments and jumbograms are rejected. No reassembly or transmission.

### Incremental capture files

```rhai
let reader = PcapReader("input.pcapng", 1000, 10485760);
let writer = PcapWriter("new-output.pcap", reader.link_type);
loop {
    let record = reader.read_record();
    if record == () { break; }
    writer.write(record);
}
writer.close();
reader.close();
```

`PcapReader(path)` accepts regular PCAP or single-link PCAPNG input. `read_packet()` returns a decoded packet or `()` at EOF. After a decode error, `read_record()` recovers the pending frame with `data`, `seconds`, `microseconds`, `caplen`, `wirelen` and `link_type`. Structural file errors terminate iteration. `PcapWriter(path [, link_type [, snaplen]])` creates a new microsecond classic PCAP (defaults: Ethernet, 65,535 bytes). `write` accepts a packet or record. No overwrite or append. I/O failure can leave a partial file. Close explicitly; aliases share both position and close state. Limits: eight open handles per engine, 65,536 records and 64 MiB of captured bytes per stream. The reader stops at its packet limit; exceeding its byte budget is an error. Script operation limits still apply.

## Capture commands

    let capture = rdpcap("/tmp/example.pcap");

    print(capture.summary());

    let pkt = capture.get(0);

    let inspect_target = "pkt";

    wrpcapng("/tmp/new-output.pcapng",capture);

In 1.2.0, F11 toggles [Vim-style editing](KEYBOARD_SHORTCUTS.md#vim-style-editing) in the script editor. Use `print(capture.summary());` to inspect the collection.

F12 authorizes one live network operation.

Live capture:

    sniff(iface,filter,count,timeout_ms)

The bounded `sniff` operation accepts at most 32 records and 2000 ms. The [continuous recorder](USER_GUIDE.md#continuous-live-capture) uses a separate storage model.

## Byte manipulation

    let bytes = slice_bytes(pkt,28,5);

    let edited = replace_bytes(pkt,28,5,bytes);

These functions return independent packet values.

Length and checksum normalization is not automatic.

## Typed fields and layer snapshots

    getlayer(pkt,0)

    getlayer(pkt,"udp")

    getlayer(pkt,"udp",0)

    getfieldval(pkt,0,"ttl")

    setfieldval(pkt,0,"ttl",32)

    layer_bytes(pkt,1)

    add_extension(pkt,"hop")

    add_extension(pkt,"destination")

    remove_extension(pkt,0)

Structured mutations preserve the existing
packet undo and redo history.

## Generic packet draft

    let draft = PacketDraft();

    add_layer(draft,"ipv4",#{
        src: ipv4_bytes("192.0.2.1"),
        dst: ipv4_bytes("192.0.2.2")
    });

    add_layer(draft,"udp",#{
        sport: 49152,
        dport: 9000
    });

    set_payload(draft,"Hello");

    let pkt = build(draft);

    let inspect_target = "pkt";

Supported additional operations:

    packet_draft(pkt)
    insert_layer(draft,index,protocol,fields)
    remove_layer(draft,index)
    replace_layer(draft,index,protocol,fields)
    setfieldval(draft,index,field,value)
    remove_payload(draft)
    build_wire(draft,"automatic")
    build_wire(draft,"manual")
    apply_draft(pkt,draft)

All draft operations are offline.

## Background capture

Live start requires explicit F12 permission. For cancellable offline replay use `sniff_start(collection, interval_ms)` as described in [AsyncSniffer](ASYNC_SNIFFER.md#cancellable-replay).

    sniff_start(interface, filter, count, timeout_ms)

Poll without blocking:

    print(sniff_status());

Request cancellation:

    sniff_cancel();

Collect after completion:

    let capture = sniff_collect();

The maximum capture duration remains 2000 ms
after capture setup.

Ctrl+X requests cancellation.

After collection, use `print(capture.summary());` to inspect the result.

## Professional workspace controls

    Ctrl+P          Command reference
    Ctrl+R          Restore layout
    Ctrl+Left       Narrow editor column
    Ctrl+Right      Widen editor column
    Ctrl+Up         Reduce upper panel height
    Ctrl+Down       Increase upper panel height
    Ctrl+N          Next decoded layer
    Ctrl+B          Previous decoded layer
    Ctrl+G          Toggle layer hex

In Capture view, Up and Down select a packet.
Enter loads the selected packet for inspection.

## Alpha.10 advanced workspace

    Ctrl+T      Expandable protocol tree
    Ctrl+H      Protocol hex coloring
    Ctrl+P      Search workspace commands

Protocol tree:

    Up/Down     Select layer
    Enter       Expand or collapse

Command palette and completion:

    Up/Down     Select candidate
    Enter       Accept
    Escape      Close

F10 remains available while popups are open.

Ctrl+X requests capture cancellation.

Network permission remains explicit.
