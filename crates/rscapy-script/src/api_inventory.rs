use rscapy_core::api_registry::{ApiCategory, ApiEffect, ApiMetadata, ApiRegistry, ApiStatus};

use ApiCategory::*;
use ApiEffect::*;
use ApiStatus::*;

type Entry = (
    &'static str,
    ApiCategory,
    ApiStatus,
    ApiEffect,
    &'static str,
    &'static str,
    &'static str,
);

const APIS: &[Entry] = &[
    (
        "Packet.dissection",
        Inspection,
        Implemented,
        Offline,
        "packet.dissection()",
        "String",
        "Summarize decoded fields and captured bytes.",
    ),
    (
        "Packet.svgdump",
        Inspection,
        Partial,
        WritesFiles,
        "packet.svgdump(path)",
        "()",
        "Export colored field-to-byte dissection to SVG. Contains captured bytes. No overwrite. 4096-byte limit.",
    ),
    (
        "Packet.pngdump",
        Inspection,
        Partial,
        WritesFiles,
        "packet.pngdump(path)",
        "()",
        "Render a graphical dissection as PNG. Contains captured bytes. No overwrite. Export limits apply.",
    ),
    (
        "sniff_start",
        Capture,
        Partial,
        NetworkCapture,
        "sniff_start(interface, filter, count, timeout_ms)",
        "()",
        "Start one bounded background capture with explicit permission.",
    ),
    (
        "sniff_status",
        Capture,
        Implemented,
        Offline,
        "sniff_status()",
        "String",
        "Poll the background capture status.",
    ),
    (
        "sniff_cancel",
        Capture,
        Implemented,
        Offline,
        "sniff_cancel()",
        "bool",
        "Request cancellation of the active capture.",
    ),
    (
        "sniff_collect",
        Capture,
        Partial,
        Offline,
        "sniff_collect()",
        "CaptureCollection or unit",
        "Collect a completed capture without blocking.",
    ),
    (
        "PacketDraft",
        Construction,
        Implemented,
        Offline,
        "PacketDraft()",
        "PacketDraft",
        "Create an empty generic packet draft.",
    ),
    (
        "packet_draft",
        Construction,
        Partial,
        Offline,
        "packet_draft(packet)",
        "PacketDraft",
        "Import a complete decoded packet.",
    ),
    (
        "add_layer",
        Manipulation,
        Partial,
        Offline,
        "add_layer(draft, protocol, fields)",
        "()",
        "Append a registered protocol layer.",
    ),
    (
        "insert_layer",
        Manipulation,
        Partial,
        Offline,
        "insert_layer(draft, index, protocol, fields)",
        "()",
        "Insert a registered layer into a draft.",
    ),
    (
        "remove_layer",
        Manipulation,
        Implemented,
        Offline,
        "remove_layer(draft, index)",
        "()",
        "Remove a draft layer.",
    ),
    (
        "replace_layer",
        Manipulation,
        Partial,
        Offline,
        "replace_layer(draft, index, protocol, fields)",
        "()",
        "Replace a draft layer.",
    ),
    (
        "set_payload",
        Manipulation,
        Implemented,
        Offline,
        "set_payload(draft, bytes_or_text)",
        "()",
        "Set bounded raw payload.",
    ),
    (
        "build_wire",
        Serialization,
        Partial,
        Offline,
        "build_wire(draft, mode)",
        "Blob",
        "Encode using automatic or manual wire policy.",
    ),
    (
        "apply_draft",
        Manipulation,
        Partial,
        Offline,
        "apply_draft(packet, draft)",
        "()",
        "Apply a built draft with packet undo history.",
    ),
    (
        "ipv4_bytes",
        Utility,
        Implemented,
        Offline,
        "ipv4_bytes(address)",
        "Blob",
        "Convert an IPv4 address to binary field data.",
    ),
    (
        "ipv6_bytes",
        Utility,
        Implemented,
        Offline,
        "ipv6_bytes(address)",
        "Blob",
        "Convert an IPv6 address to binary field data.",
    ),
    (
        "layer_bytes",
        Inspection,
        Implemented,
        Offline,
        "layer_bytes(packet, index)",
        "Blob",
        "Extract the exact decoded byte range of a layer.",
    ),
    (
        "add_extension",
        Manipulation,
        Partial,
        Offline,
        "add_extension(packet, name)",
        "()",
        "Insert a supported empty IPv6 extension header with undo.",
    ),
    (
        "remove_extension",
        Manipulation,
        Partial,
        Offline,
        "remove_extension(packet, index)",
        "()",
        "Remove a supported IPv6 extension header by extension index.",
    ),
    (
        "insert_bytes",
        Manipulation,
        Partial,
        Offline,
        "insert_bytes(packet, offset, bytes)",
        "Packet",
        "Return a packet with inserted raw bytes.",
    ),
    (
        "remove_bytes",
        Manipulation,
        Partial,
        Offline,
        "remove_bytes(packet, offset, length)",
        "Packet",
        "Return a packet with removed raw bytes.",
    ),
    (
        "replace_bytes",
        Manipulation,
        Partial,
        Offline,
        "replace_bytes(packet, offset, length, bytes)",
        "Packet",
        "Return a packet with replaced raw bytes.",
    ),
    (
        "slice_bytes",
        Manipulation,
        Implemented,
        Offline,
        "slice_bytes(packet, offset, length)",
        "Blob",
        "Extract a bounded byte range.",
    ),
    (
        "CaptureCollection.get",
        Capture,
        Partial,
        Offline,
        "capture.get(index)",
        "Packet",
        "Extract an independent packet. Brackets also support negative offsets: capture[-1].",
    ),
    (
        "CaptureCollection.replace",
        Manipulation,
        Partial,
        Offline,
        "capture.replace(index, packet)",
        "()",
        "Replace a complete capture record with an edited packet.",
    ),
    (
        "CaptureCollection.summary",
        Capture,
        Implemented,
        Offline,
        "capture.summary()",
        "String",
        "Display bounded capture records and their metadata.",
    ),
    (
        "protocol_info",
        Discovery,
        Implemented,
        Offline,
        "protocol_info(name)",
        "String",
        "Show protocol metadata and field definitions from the registry.",
    ),
    (
        "answers",
        RequestResponse,
        Partial,
        Offline,
        "answers(response, request)",
        "Boolean",
        "Match supported UDP flows using reversed endpoints.",
    ),
    (
        "sr_memory",
        RequestResponse,
        Partial,
        Offline,
        "sr_memory(request, candidates)",
        "ResponseSet",
        "Match supplied packet candidates without network I/O.",
    ),
    (
        "sr1_memory",
        RequestResponse,
        Partial,
        Offline,
        "sr1_memory(request, candidates)",
        "Packet | Unit",
        "Return the first supplied matching UDP response.",
    ),
    (
        "ResponseSet.responses",
        RequestResponse,
        Implemented,
        Offline,
        "result.responses()",
        "PacketList",
        "Return independent snapshots of matching responses.",
    ),
    (
        "send_preview",
        NetworkIo,
        Implemented,
        Offline,
        "send_preview(packet)",
        "String",
        "Validate wire structure without network transmission.",
    ),
    (
        "send_memory",
        NetworkIo,
        Implemented,
        Offline,
        "send_memory(packet)",
        "String",
        "Perform byte-exact memory transport without network I/O.",
    ),
    (
        "build",
        Construction,
        Partial,
        Offline,
        "build(stack)",
        "Packet",
        "Build supported layer combinations into wire bytes.",
    ),
    (
        "PacketList.filter",
        PacketList,
        Implemented,
        Offline,
        "list.filter(predicate_or_protocol)",
        "PacketList",
        "Select independent snapshots with a boolean predicate or a layer name.",
    ),
    (
        "PacketList.getlayer",
        PacketList,
        Partial,
        Offline,
        "list.getlayer(protocol [, occurrence])",
        "Array",
        "Return matching layer maps in order; occurrence is zero-based. Skip absent layers.",
    ),
    (
        "Packet.graph",
        Inspection,
        Implemented,
        Offline,
        "packet.graph([format])",
        "String",
        "Draw the decoded layer stack with offsets and sizes. Formats: text (default), svg, dot.",
    ),
    (
        "PacketList.conversations",
        PacketList,
        Partial,
        Offline,
        "list.conversations([format])",
        "String",
        "Draw observed directed conversations with counts and packet indices. Formats: text (default), svg, dot. Packets without a supported endpoint pair are counted as skipped.",
    ),
    (
        "Packet.pdfdump",
        Inspection,
        Partial,
        WritesFiles,
        "packet.pdfdump(path)",
        "()",
        "Write a PDF field layout without field values or overwriting files.",
    ),
    (
        "Packet.psdump",
        Inspection,
        Partial,
        WritesFiles,
        "packet.psdump(path)",
        "()",
        "Write a PostScript field layout without field values or overwriting files.",
    ),
    (
        "PacketList.plot",
        PacketList,
        Partial,
        Offline,
        "list.plot([field [, format]])",
        "String",
        "Plot packet lengths or a numeric field in list order as text or SVG.",
    ),
    (
        "PacketList.multiplot",
        PacketList,
        Partial,
        Offline,
        "list.multiplot(fields [, format])",
        "String",
        "Plot one to eight numeric field series as text or SVG.",
    ),
    (
        "PacketList.diffplot",
        PacketList,
        Partial,
        Offline,
        "list.diffplot([field [, format]])",
        "String",
        "Plot consecutive length or field differences as text or SVG, preserving gaps.",
    ),
    (
        "PacketList.afterglow",
        PacketList,
        Partial,
        Offline,
        "list.afterglow([format])",
        "String",
        "Connect sources, packet events and destinations in text, SVG or DOT.",
    ),
    (
        "PacketList.timeline",
        PacketList,
        Implemented,
        Offline,
        "list.timeline([format])",
        "String",
        "Show packets chronologically with original indices as text or SVG.",
    ),
    (
        "PacketList.sequence",
        PacketList,
        Partial,
        Offline,
        "list.sequence([format])",
        "String",
        "Group observed directions into session sequences without stream reconstruction. Formats: text, svg.",
    ),
    (
        "PacketList.protocols",
        PacketList,
        Implemented,
        Offline,
        "list.protocols([format])",
        "String",
        "Count packets containing each protocol as text or SVG.",
    ),
    (
        "PacketList.histogram",
        PacketList,
        Implemented,
        Offline,
        "list.histogram([width_bytes] [, format])",
        "String",
        "Group packet lengths into equal-width bins as text or SVG.",
    ),
    (
        "PacketList.bandwidth",
        PacketList,
        Implemented,
        Offline,
        "list.bandwidth([interval_ms] [, format])",
        "String",
        "Show bytes and packets per second for ordered timestamps as text or SVG. Default: 1000 ms.",
    ),
    (
        "PacketList.nsummary",
        PacketList,
        Partial,
        Offline,
        "list.nsummary()",
        "String",
        "Number packet summaries starting at zero.",
    ),
    (
        "PacketList.show",
        PacketList,
        Partial,
        Offline,
        "list.show()",
        "String",
        "Return numbered packet details within the display limit.",
    ),
    (
        "PacketList.hexdump",
        PacketList,
        Partial,
        Offline,
        "list.hexdump()",
        "String",
        "Return numbered, bounded hex dumps. At most 4096 bytes per packet.",
    ),
    (
        "PacketList.slice",
        PacketList,
        Implemented,
        Offline,
        "list.slice(start, end)",
        "PacketList",
        "Copy a half-open range with negative offsets and clamped bounds.",
    ),
    (
        "PacketList.push",
        PacketList,
        Implemented,
        Offline,
        "list.push(packet)",
        "()",
        "Append an independent packet snapshot.",
    ),
    (
        "PacketList.get",
        PacketList,
        Implemented,
        Offline,
        "list.get(index)",
        "Packet",
        "Return an independent packet copy.",
    ),
    (
        "PacketList.remove",
        PacketList,
        Implemented,
        Offline,
        "list.remove(index)",
        "Packet",
        "Remove and return a packet.",
    ),
    (
        "PacketList.clear",
        PacketList,
        Implemented,
        Offline,
        "list.clear()",
        "()",
        "Remove all packets from the collection.",
    ),
    (
        "packet",
        Construction,
        Implemented,
        Offline,
        "packet(protocol, bytes)",
        "Packet",
        "Create a native packet from bytes.",
    ),
    (
        "packet_hex",
        Construction,
        Implemented,
        Offline,
        "packet_hex(protocol, hex)",
        "Packet",
        "Create a native packet from hexadecimal data.",
    ),
    (
        "ipv4_udp",
        Construction,
        Implemented,
        Offline,
        "ipv4_udp(src, dst, sport, dport, payload)",
        "Packet",
        "Construct an IPv4 UDP packet.",
    ),
    (
        "print",
        Inspection,
        Implemented,
        Offline,
        "print(value)",
        "()",
        "Print a value or packet summary.",
    ),
    (
        "println",
        Inspection,
        Partial,
        Offline,
        "println(packet|string|integer)",
        "()",
        "Print supported values to standard output.",
    ),
    (
        "summary",
        Inspection,
        Implemented,
        Offline,
        "summary(packet)",
        "String",
        "Return a packet summary.",
    ),
    (
        "show",
        Inspection,
        Implemented,
        Offline,
        "show(packet)",
        "String",
        "Return detailed packet inspection.",
    ),
    (
        "hexdump",
        Inspection,
        Implemented,
        Offline,
        "hexdump(packet)",
        "String",
        "Return a bounded hexadecimal dump.",
    ),
    (
        "hexstr",
        Serialization,
        Implemented,
        Offline,
        "hexstr(packet)",
        "String",
        "Return hexadecimal packet bytes.",
    ),
    (
        "hexdiff",
        Inspection,
        Implemented,
        Offline,
        "hexdiff(first, second)",
        "String",
        "Compare two packet byte sequences.",
    ),
    (
        "raw",
        Serialization,
        Implemented,
        Offline,
        "raw(packet)",
        "Blob",
        "Return packet wire bytes.",
    ),
    (
        "to_hex",
        Serialization,
        Implemented,
        Offline,
        "to_hex(packet)",
        "String",
        "Serialize packet bytes to hexadecimal.",
    ),
    (
        "to_bytes",
        Serialization,
        Implemented,
        Offline,
        "to_bytes(packet)",
        "Blob",
        "Return packet bytes.",
    ),
    (
        "clone",
        Manipulation,
        Implemented,
        Offline,
        "clone(packet)",
        "Packet",
        "Clone a native packet independently.",
    ),
    (
        "copy",
        Manipulation,
        Implemented,
        Offline,
        "copy(packet)",
        "Packet",
        "Create an independent packet copy.",
    ),
    (
        "get",
        Inspection,
        Partial,
        Offline,
        "get(packet, layer, field)",
        "Integer",
        "Read an unsigned integer field.",
    ),
    (
        "set",
        Manipulation,
        Partial,
        Offline,
        "set(packet, layer, field, value)",
        "()",
        "Edit a supported unsigned IP field.",
    ),
    (
        "replace",
        Manipulation,
        Implemented,
        Offline,
        "replace(packet, offset, length, bytes)",
        "()",
        "Replace a range of raw packet bytes.",
    ),
    (
        "normalize",
        Manipulation,
        Partial,
        Offline,
        "normalize(packet)",
        "()",
        "Normalize supported IP packets.",
    ),
    (
        "resolve",
        Manipulation,
        Partial,
        Offline,
        "resolve(packet)",
        "()",
        "Resolve supported IPv4 UDP dependencies.",
    ),
    (
        "undo",
        Manipulation,
        Implemented,
        Offline,
        "undo(packet)",
        "Boolean",
        "Undo a packet modification.",
    ),
    (
        "redo",
        Manipulation,
        Implemented,
        Offline,
        "redo(packet)",
        "Boolean",
        "Redo a packet modification.",
    ),
    (
        "reset",
        Manipulation,
        Implemented,
        Offline,
        "reset(packet)",
        "()",
        "Restore original packet bytes.",
    ),
    (
        "ls",
        Discovery,
        Partial,
        Offline,
        "ls()",
        "String",
        "List registered protocols. ls(name) or ls(packet) shows field metadata for a protocol or outer header.",
    ),
    (
        "lsc",
        Discovery,
        Implemented,
        Offline,
        "lsc()",
        "String",
        "List callable native API entries.",
    ),
    (
        "help",
        Discovery,
        Implemented,
        Offline,
        "help() | help(name)",
        "String",
        "Display API help and implementation status.",
    ),
    (
        "complete",
        Discovery,
        Implemented,
        Offline,
        "complete(prefix)",
        "Array",
        "Complete callable API names.",
    ),
    (
        "api_status",
        Discovery,
        Implemented,
        Offline,
        "api_status(name)",
        "String",
        "Return implementation status.",
    ),
    (
        "api_inventory",
        Discovery,
        Implemented,
        Offline,
        "api_inventory()",
        "String",
        "List implemented and planned API entries.",
    ),
    (
        "api_counts",
        Discovery,
        Implemented,
        Offline,
        "api_counts()",
        "String",
        "Count API entries by implementation status.",
    ),
    (
        "haslayer",
        Inspection,
        Implemented,
        Offline,
        "haslayer(packet, protocol)",
        "Boolean",
        "Check whether a decoded layer exists.",
    ),
    (
        "layers",
        Inspection,
        Implemented,
        Offline,
        "layers(packet)",
        "Array",
        "Return decoded headers. layers(packet, true) includes nonempty Raw payload.",
    ),
    (
        "Packet.original",
        Inspection,
        Implemented,
        Offline,
        "packet.original",
        "Blob",
        "Return an independent copy of the initial bytes, before edits.",
    ),
    (
        "Packet.time",
        Inspection,
        Implemented,
        Offline,
        "packet.time",
        "Float",
        "Capture or creation timestamp in Unix seconds. Use time_micros for exact values.",
    ),
    (
        "Packet.time_micros",
        Inspection,
        Implemented,
        Offline,
        "packet.time_micros",
        "Integer",
        "Capture or creation timestamp in integer microseconds since the Unix epoch.",
    ),
    (
        "Packet.wirelen",
        Inspection,
        Implemented,
        Offline,
        "packet.wirelen",
        "Integer or ()",
        "Original length reported by the capture, or () for a constructed packet.",
    ),
    (
        "Packet.link_type",
        Inspection,
        Implemented,
        Offline,
        "packet.link_type",
        "Integer or ()",
        "Capture link type reported by libpcap, or () for a constructed packet.",
    ),
    (
        "Packet.payload",
        Inspection,
        Partial,
        Offline,
        "packet.payload",
        "Map or ()",
        "Detached layer immediately inside the first header, or () if absent.",
    ),
    (
        "payload_of",
        Inspection,
        Implemented,
        Offline,
        "packet.payload_of(index)",
        "Map or ()",
        "Get the next layer by zero-based index, including Raw.",
    ),
    (
        "underlayer",
        Inspection,
        Partial,
        Offline,
        "packet.underlayer(index)",
        "Map or ()",
        "Get the enclosing header of a layer by zero-based index.",
    ),
    (
        "firstlayer",
        Inspection,
        Partial,
        Offline,
        "firstlayer(packet)",
        "Map",
        "Return the outermost layer as a detached snapshot.",
    ),
    (
        "lastlayer",
        Inspection,
        Partial,
        Offline,
        "lastlayer(packet)",
        "Map",
        "Return the innermost layer, including nonempty Raw payload.",
    ),
    (
        "Ether",
        Construction,
        Partial,
        Offline,
        "Ether(src, dst)",
        "LayerStack",
        "Construct an Ethernet layer with explicit MAC addresses.",
    ),
    (
        "IP",
        Construction,
        Partial,
        Offline,
        "IP(src, dst)",
        "LayerStack",
        "Construct an IPv4 layer.",
    ),
    (
        "IPv6",
        Construction,
        Partial,
        Offline,
        "IPv6(src, dst)",
        "LayerStack",
        "Construct an IPv6 layer.",
    ),
    (
        "TCP",
        Construction,
        Partial,
        Offline,
        "TCP(sport, dport)",
        "LayerStack",
        "Construct a TCP layer with default header fields.",
    ),
    (
        "UDP",
        Construction,
        Partial,
        Offline,
        "UDP(sport, dport)",
        "LayerStack",
        "Construct a UDP layer.",
    ),
    (
        "ARP",
        Construction,
        Planned,
        Offline,
        "ARP(...)",
        "Layer",
        "Planned ARP layer constructor.",
    ),
    (
        "ICMP",
        Construction,
        Planned,
        Offline,
        "ICMP(...)",
        "Layer",
        "Planned ICMP layer constructor.",
    ),
    (
        "DNS",
        Construction,
        Planned,
        Offline,
        "DNS(...)",
        "Layer",
        "Planned DNS layer constructor.",
    ),
    (
        "Raw",
        Construction,
        Partial,
        Offline,
        "Raw(text|bytes)",
        "LayerStack",
        "Construct a raw payload layer.",
    ),
    (
        "send",
        NetworkIo,
        Partial,
        NetworkTransmit,
        "send(packet)",
        "String",
        "Linux raw IPv4, one packet, explicit TUI permission.",
    ),
    (
        "sendp",
        NetworkIo,
        Partial,
        NetworkTransmit,
        "sendp(packet, iface)",
        "String",
        "Send one Ethernet frame with one-shot TUI permission.",
    ),
    (
        "send_async",
        NetworkIo,
        Partial,
        NetworkTransmit,
        "send_async(packet)",
        "String",
        "Submit one raw IPv4 packet with one-shot permission. Poll send_status().",
    ),
    (
        "sendp_async",
        NetworkIo,
        Partial,
        NetworkTransmit,
        "sendp_async(packet, iface)",
        "String",
        "Submit one Ethernet frame with one-shot permission. Poll send_status().",
    ),
    (
        "send_status",
        NetworkIo,
        Implemented,
        Offline,
        "send_status()",
        "String",
        "Poll the background send slot and consume a completed report.",
    ),
    (
        "sendpfast",
        NetworkIo,
        Planned,
        NetworkTransmit,
        "sendpfast(...)",
        "Report",
        "Planned replay backend.",
    ),
    (
        "sr",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "sr(...)",
        "ResponseSet",
        "Planned request and response API.",
    ),
    (
        "sr1",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "sr1(...)",
        "Packet",
        "Planned first-response API.",
    ),
    (
        "srp",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "srp(...)",
        "ResponseSet",
        "Planned Ethernet request and response.",
    ),
    (
        "srp1",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "srp1(...)",
        "Packet",
        "Planned first Ethernet response.",
    ),
    (
        "srloop",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "srloop(...)",
        "ResponseSet",
        "Planned bounded request loop.",
    ),
    (
        "srploop",
        RequestResponse,
        Planned,
        NetworkTransmit,
        "srploop(...)",
        "ResponseSet",
        "Planned bounded Ethernet request loop.",
    ),
    (
        "sniff",
        Capture,
        Partial,
        NetworkCapture,
        "sniff(iface, filter, count, timeout_ms)",
        "CaptureCollection",
        "Bounded synchronous capture with explicit permission.",
    ),
    (
        "AsyncSniffer",
        Capture,
        Partial,
        NetworkCapture,
        "AsyncSniffer(#{offline: path_or_capture}) or AsyncSniffer(#{iface: name, timeout_ms: ms}) or AsyncSniffer(iface, filter, count, timeout_ms)",
        "AsyncSniffer",
        "Options: count (1..32), store, started_callback, lfilter, prn, stop_filter. Live filter is BPF; offline filter aliases lfilter. Offline scans up to 32 records; live callbacks run at collection.",
    ),
    (
        "AsyncSniffer.start",
        Capture,
        Partial,
        NetworkCapture,
        "sniffer.start()",
        "()",
        "Process offline input synchronously or start one authorized, bounded background capture. Join before restarting live capture.",
    ),
    (
        "AsyncSniffer.join",
        Capture,
        Partial,
        Offline,
        "sniffer.join() or sniffer.join(timeout_ms)",
        "CaptureCollection or unit",
        "Collect once and cache results. Wait 0..2000 ms (default 2000); unit means still pending. Use join(0) to poll.",
    ),
    (
        "AsyncSniffer.stop",
        Capture,
        Partial,
        Offline,
        "sniffer.stop() or sniffer.stop(false)",
        "CaptureCollection or unit",
        "Request cancellation and join; false polls without waiting. Join again if pending.",
    ),
    (
        "AsyncSniffer.status",
        Capture,
        Implemented,
        Offline,
        "sniffer.status()",
        "String",
        "Poll without collecting: Idle, Running, Cancelling, Completed, Failed or Collected (drained elsewhere).",
    ),
    (
        "AsyncSniffer.running",
        Capture,
        Implemented,
        Offline,
        "sniffer.running",
        "bool",
        "True while running or cancelling.",
    ),
    (
        "AsyncSniffer.results",
        Capture,
        Implemented,
        Offline,
        "sniffer.results",
        "CaptureCollection or unit",
        "Stored records after processing; empty with store: false, unit before collection.",
    ),
    (
        "AsyncSniffer.count",
        Capture,
        Implemented,
        Offline,
        "sniffer.count",
        "int",
        "Number accepted after processing, independent of storage; includes the stop packet.",
    ),
    (
        "bridge_and_sniff",
        Capture,
        Planned,
        NetworkTransmit,
        "bridge_and_sniff(...)",
        "Report",
        "Planned bridge backend.",
    ),
    (
        "rdpcap",
        Capture,
        Partial,
        ReadsFiles,
        "rdpcap(path)",
        "CaptureCollection",
        "Read bounded PCAP or PCAPNG. rdpcap(path, count) reads the first 1..32 records; -1 uses strict full-file mode.",
    ),
    (
        "wrpcap",
        Capture,
        Partial,
        WritesFiles,
        "wrpcap(path, capture)",
        "()",
        "Export a bounded single-link-type PCAP without overwrite.",
    ),
    (
        "wrpcapng",
        Capture,
        Partial,
        WritesFiles,
        "wrpcapng(path, capture)",
        "()",
        "Export a bounded single-interface PCAPNG without overwrite.",
    ),
    (
        "PcapReader",
        Capture,
        Planned,
        ReadsFiles,
        "PcapReader(...)",
        "Reader",
        "Planned streaming capture reader.",
    ),
    (
        "PcapWriter",
        Capture,
        Planned,
        WritesFiles,
        "PcapWriter(...)",
        "Writer",
        "Planned streaming capture writer.",
    ),
    (
        "PacketList",
        PacketList,
        Partial,
        Offline,
        "PacketList()",
        "PacketList",
        "Create an iterable list of up to 32 packets from an array or capture. PacketList(capture) decodes all records or fails. Index by position or layer name.",
    ),
    (
        "getlayer",
        Inspection,
        Partial,
        Offline,
        "getlayer(packet, index_or_name)",
        "Map",
        "Return a typed snapshot by index or protocol occurrence. Brackets also work: packet[0] or packet[\"IP\"].",
    ),
    (
        "getfieldval",
        Inspection,
        Partial,
        Offline,
        "getfieldval(packet, index, field)",
        "Dynamic",
        "Read a typed public field. getfieldval(packet, field) searches from the outermost layer.",
    ),
    (
        "setfieldval",
        Manipulation,
        Partial,
        Offline,
        "setfieldval(packet, index, field, value)",
        "()",
        "Edit supported unsigned raw IP fields with dependency repair and undo.",
    ),
    (
        "add_payload",
        Manipulation,
        Planned,
        Offline,
        "add_payload(...)",
        "()",
        "Planned structured payload insertion.",
    ),
    (
        "remove_payload",
        Manipulation,
        Implemented,
        Offline,
        "remove_payload(draft)",
        "()",
        "Clear the bounded raw draft payload.",
    ),
    (
        "show2",
        Inspection,
        Partial,
        Offline,
        "show2(packet_or_stack)",
        "String",
        "Assemble and inspect supported standard layers without modifying the source packet.",
    ),
    (
        "sprintf",
        Inspection,
        Partial,
        Offline,
        "sprintf(packet, template)",
        "String",
        "Format %IP.src%, %r,UDP.dport% and nested {UDP:...} conditions. Missing fields return ??.",
    ),
    (
        "bind_layers",
        Protocol,
        Planned,
        Offline,
        "bind_layers(...)",
        "()",
        "Planned scripting protocol binding.",
    ),
    (
        "split_layers",
        Protocol,
        Planned,
        Offline,
        "split_layers(...)",
        "()",
        "Planned protocol binding removal.",
    ),
    (
        "load_layer",
        Protocol,
        Planned,
        Offline,
        "load_layer(...)",
        "()",
        "Planned protocol module activation.",
    ),
    (
        "load_contrib",
        Protocol,
        Planned,
        Offline,
        "load_contrib(...)",
        "()",
        "Planned contrib module activation.",
    ),
    (
        "fragment",
        Manipulation,
        Planned,
        Offline,
        "fragment(...)",
        "PacketList",
        "Planned IPv4 fragmentation.",
    ),
    (
        "defragment",
        Session,
        Planned,
        Offline,
        "defragment(...)",
        "PacketList",
        "Planned IP reassembly.",
    ),
    (
        "fragment6",
        Manipulation,
        Planned,
        Offline,
        "fragment6(...)",
        "PacketList",
        "Planned IPv6 fragmentation.",
    ),
    (
        "get_if_list",
        Utility,
        Implemented,
        ReadsLocalState,
        "get_if_list()",
        "Array",
        "List available capture interface names.",
    ),
    (
        "get_if_addr",
        Utility,
        Partial,
        ReadsLocalState,
        "get_if_addr(iface)",
        "String",
        "Return the first IPv4 address of an interface.",
    ),
    (
        "get_if_hwaddr",
        Utility,
        Partial,
        ReadsLocalState,
        "get_if_hwaddr(iface)",
        "String",
        "Read the Ethernet MAC address from Linux sysfs.",
    ),
    (
        "wireshark",
        Utility,
        Planned,
        ExternalProcess,
        "wireshark(...)",
        "()",
        "Planned external analyzer integration.",
    ),
    (
        "fuzz",
        Utility,
        Planned,
        Offline,
        "fuzz(...)",
        "Packet",
        "Planned offline packet fuzzing API.",
    ),
    (
        "linehexdump",
        Inspection,
        Implemented,
        Offline,
        "linehexdump(packet_or_blob [, onlyasc, onlyhex])",
        "String",
        "Return hex and ASCII columns. Optional flags are booleans. Layer stacks also work.",
    ),
    (
        "chexdump",
        Inspection,
        Implemented,
        Offline,
        "chexdump(packet_or_blob)",
        "String",
        "Return comma-separated C hex literals within the output limit.",
    ),
    (
        "repr_hex",
        Serialization,
        Implemented,
        Offline,
        "repr_hex(packet_or_blob)",
        "String",
        "Return lowercase hexadecimal text without separators.",
    ),
    (
        "bytes_hex",
        Serialization,
        Implemented,
        Offline,
        "bytes_hex(packet_or_blob)",
        "Blob",
        "Encode bytes as lowercase ASCII hexadecimal pairs.",
    ),
    (
        "hex_bytes",
        Serialization,
        Implemented,
        Offline,
        "hex_bytes(text_or_blob)",
        "Blob",
        "Decode contiguous ASCII hex pairs, up to 65535 bytes.",
    ),
];

pub fn registry() -> Result<ApiRegistry, String> {
    let mut registry = ApiRegistry::default();

    for &(name, category, status, effect, signature, returns, description) in APIS {
        registry.register(ApiMetadata {
            name: name.into(),
            category,
            status,
            effect,
            signature: signature.into(),
            returns: returns.into(),
            description: description.into(),
        })?;
    }

    Ok(registry)
}

pub fn inventory() -> Result<String, String> {
    let registry = registry()?;

    Ok(registry
        .callable()
        .iter()
        .map(|entry| {
            format!(
                "{} | {} | {}",
                entry.name,
                entry.status.as_str(),
                entry.category.as_str()
            )
        })
        .collect::<Vec<_>>()
        .join(&char::from(10).to_string()))
}

pub fn help(name: &str) -> Result<String, String> {
    let registry = registry()?;

    registry
        .get(name)
        .filter(|entry| entry.status.callable())
        .map(ApiMetadata::render)
        .ok_or_else(|| format!("Unknown API: {name}"))
}

pub fn callable() -> Result<String, String> {
    let registry = registry()?;

    Ok(registry
        .callable()
        .iter()
        .map(|entry| entry.signature.as_str())
        .collect::<Vec<_>>()
        .join(&char::from(10).to_string()))
}

pub fn counts() -> Result<String, String> {
    let counts = registry()?.counts();

    Ok(format!(
        "Total: {} | Implemented: {} | Partial: {} | Planned: {}",
        counts.total(),
        counts.implemented,
        counts.partial,
        counts.planned
    ))
}

pub fn user_help() -> Result<String, String> {
    let protocols = rscapy_packet::standard::unified::registry()?;

    let apis = registry()?;

    let registered = protocols.list();

    let mut lines = vec![
        "RScapy Interactive Help".to_string(),
        "=======================".to_string(),
        String::new(),
        format!("Registered protocols: {}", registered.len()),
        String::new(),
    ];

    let groups = [
        (
            "Layer 2 - Data Link",
            &["ethernet", "arp", "rarp", "vlan"][..],
        ),
        (
            "Wi-Fi - offline inspection",
            rscapy_packet::standard::wifi::IDS,
        ),
        ("Layer 3 - Network", &["ipv4", "ipv6", "icmp", "icmpv6"][..]),
        ("Layer 4 - Transport", &["tcp", "udp"][..]),
        (
            "Layer 7 - Application",
            &["dns", "bootp", "dhcp", "dhcpv6"][..],
        ),
        (
            "IPv6 Extension Headers",
            &[
                "ipv6_hop",
                "ipv6_destination",
                "ipv6_fragment",
                "ipv6_routing",
            ][..],
        ),
    ];

    for (heading, ids) in groups {
        lines.push(heading.to_string());

        for metadata in &registered {
            if ids.contains(&metadata.id.as_str()) {
                lines.push(format!("  {:<22} {}", metadata.id, metadata.name,));
            }
        }

        lines.push(String::new());
    }

    let other = registered
        .iter()
        .filter(|metadata| {
            !groups
                .iter()
                .any(|(_, ids)| ids.contains(&metadata.id.as_str()))
        })
        .collect::<Vec<_>>();

    if !other.is_empty() {
        lines.push("Additional protocols".into());

        for metadata in other {
            lines.push(format!("  {:<22} {}", metadata.id, metadata.name,));
        }

        lines.push(String::new());
    }

    lines.push("Discovery".into());
    lines.push("  ls()                List registered protocols".into());
    lines.push("  lsc()               List callable commands".into());
    lines.push("  help()              Show interactive help".into());
    lines.push("  help(name)          Show command or protocol details".into());
    lines.push("  protocol_info(name) Show protocol field definitions".into());
    lines.push(String::new());

    lines.push("Live Capture Workspace".into());
    lines.push("  Ctrl+Shift+S        Capture settings".into());
    lines.push("  Ctrl+Shift+B        Foreground / Background".into());
    lines.push("  Ctrl+Shift+C        Capture dashboard".into());
    lines.push("  Ctrl+X              Stop capture".into());
    lines.push("  F12                 Authorize network operation".into());
    lines.push(String::new());

    let categories = [
        (ApiCategory::Construction, "Packet Construction"),
        (ApiCategory::Manipulation, "Packet Manipulation"),
        (ApiCategory::Inspection, "Packet Inspection"),
        (ApiCategory::Capture, "Capture and Capture Files"),
        (ApiCategory::NetworkIo, "Network Operations"),
        (ApiCategory::RequestResponse, "Request and Response"),
        (ApiCategory::PacketList, "Packet Collections"),
        (ApiCategory::Serialization, "Serialization"),
        (ApiCategory::Protocol, "Protocol Utilities"),
        (ApiCategory::Session, "Sessions"),
        (ApiCategory::Utility, "Utilities"),
        (ApiCategory::Discovery, "API Discovery"),
    ];

    for (category, heading) in categories {
        let entries = apis
            .callable()
            .into_iter()
            .filter(|entry| entry.category == category)
            .collect::<Vec<_>>();

        if entries.is_empty() {
            continue;
        }

        lines.push(heading.to_string());

        for entry in entries {
            lines.push(format!("  {} -> {}", entry.signature, entry.returns,));

            lines.push(format!("    {}", entry.description,));

            if entry.status == ApiStatus::Partial {
                lines.push("    Supported subset; see command details.".into());
            }
        }

        lines.push(String::new());
    }

    Ok(lines.join(&char::from(10).to_string()))
}

pub fn user_help_topic(name: &str) -> Result<String, String> {
    let catalog = rscapy_packet::standard::catalog::Catalog::current()?;

    if let Ok(metadata) = catalog.protocol_metadata(&rscapy_packet::payload::protocol_id(name)) {
        let mut lines = vec![
            format!("Protocol: {} ({})", metadata.name, metadata.id),
            metadata.description,
            String::new(),
            "Fields:".into(),
        ];

        for field in &metadata.fields {
            lines.push(format!(
                "  {} | {:?} | {}",
                field.name, field.kind, field.description,
            ));
        }

        return Ok(lines.join(&char::from(10).to_string()));
    }

    help(name)
}
