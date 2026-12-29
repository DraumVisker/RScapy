# RScapy Command Reference

These examples target RScapy 1.2.0. Live networking remains experimental.

Use `rscapy shell` for the named byte buffers below. Rhai examples belong in the default `rscapy` workspace, not the shell. See the [handbook](RSCAPY_HANDBOOK.md#choose-an-interface), [current scripting inventory](development/COMMANDS.md) and [keyboard shortcuts](KEYBOARD_SHORTCUTS.md).

## Offline Rhai workflows

Try this in Dracula. No interface or network permission is needed:

```rhai
let a = build(IP("192.0.2.1","192.0.2.2")/UDP(12345,53));
let b = build(IP("192.0.2.2","192.0.2.1")/UDP(53,12345));
let replies = PacketList(b);
sr(a, replies).answered == 1
```

- `sr` (IP) and `srp` (Ethernet) match one request or a nonempty packet list against the same candidate list independently. `sr1` and `srp1` return the first match or `()`. `srloop` and `srploop` take one request and an array of 1–32 candidate lists. Matching covers selected UDP, TCP acknowledgment and ICMP echo exchanges, not arbitrary protocols.
- `sendpfast(frames)` copies an Ethernet list through memory in order. `bridge_and_sniff(left, right)` alternates simulated forwarding starting on the left, then drains the remainder. Both return at most 32 packets. Neither uses interfaces, packet timing or external replay tools.
- `fuzz(IP()/UDP(9000)/Raw("abc"), 42)` returns a reproducible packet without changing the stack. Omit the seed for a fresh sample. Only omitted defaults vary: IPv4 TTL/ID, IPv6 hop limit, UDP/TCP source port, TCP sequence/window, ICMP ID/sequence and DNS ID.
- `load_layer("udp")` selects a registered layer. `load_contrib("demo", [ ["kind",4], ["code",12] ])` creates local rules for `packet_draft(#{kind:10,code:291}, rules)` or `packet_draft(bytes, rules)`. Assign the result to `rules` first. Use 1–32 unsigned fields of 1–32 bits each, most significant bit first, totaling whole bytes. Both loaders accept an optional final profile string (version 1, up to 8,192 bytes and 32 records). Neither imports executable plugins.
- `wireshark(path)` requires a Linux embedding host to call `authorize_wireshark_once(path)` before submission. The exact-path grant expires after that submission, even on failure. F12 does not grant it. The unprivileged host validates a regular PCAP/PCAPNG file of at most 32 MiB and waits for `/usr/bin/wireshark` to close. This requires `/proc` and anonymous temporary file support in `/tmp`. Only open trusted captures.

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

In 1.2.0, put the flag before the quoted Rhai script or use it alone to open Dracula. It is not a `shell` command. Native defaults apply without the flag.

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

Network API entries marked planned are not
available for execution.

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
