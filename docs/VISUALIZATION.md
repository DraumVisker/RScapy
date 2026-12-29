# Offline packet visualization

Use `graph()` to inspect one packet, `conversations()` to count directed flows, and `sequence()` to see both directions together. For sizes, fields and rates, use the charts below. These views do not send packets, infer replies or reassemble streams.

## Try it in Rhai

From the repository root, run `rscapy`, paste this block into the Dracula editor and press **F5**. Press **Alt+G** to explore the same data without rerunning the script.

```rhai
let pkt = (IP("192.0.2.10", "192.0.2.20") / UDP(51000, 9000) / Raw("demo")).build();
let reply = (IP("192.0.2.20", "192.0.2.10") / UDP(9000, 51000) / Raw("reply")).build();
let packets = PacketList([pkt, pkt, reply]);
print(pkt.graph());
print(packets.conversations());
print(packets.timeline());
print(packets.sequence());
print(packets.afterglow());
print(packets.plot());
print(packets.diffplot());
print(packets.multiplot(["length", "udp.sport"]));
print(packets.histogram(16));
print(packets.protocols());
let drawing = packets.plot("udp.sport", "svg");
```

Expect lengths `32 32 33` and differences `NA 0 1`. The first two packets share a timestamp and a directed edge. The reverse packet creates another edge but belongs to the same UDP sequence. The name `reply` is just a variable, not a match inferred by RScapy.

For capture timing, run this independent example. `rdpcap` returns a capture; `PacketList` converts its records to packet copies.

```rhai
let capture = rdpcap("fixtures/pcap/analysis-arp.pcap", 1);
let packets = PacketList(capture);
print(packets.timeline());
print(packets.bandwidth(250));
let diagram = packets.afterglow("dot");
```

With one packet in a 250 ms interval, the rate is **4 packets/s**, not 1. This is a bin average, not a measurement of link capacity.

## CLI examples

Run these examples from the repository root with the installed `rscapy` command. Use a fresh output directory for exports or check that the destination paths are unused.

```text
graph-packet PROTOCOL HEX [FORMAT]
graph-pcap PATH [FORMAT] [COUNT]
chart-pcap PATH VIEW [FORMAT] [PARAMETER] [COUNT]
pdfdump PROTOCOL HEX OUTPUT
psdump PROTOCOL HEX OUTPUT
```

`FORMAT` defaults to `text`. With `chart-pcap`, supply the format before a parameter. To specify a count without a parameter, put `-` in the parameter slot. `graph-pcap` has no parameter slot. Quote spaced hex so it stays one argument.

```sh
rscapy graph-packet udp 1388232800080000 svg > layers.svg
rscapy graph-pcap fixtures/pcap/analysis-arp.pcap dot 1 > flows.dot
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap protocols
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap timeline text - 1
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap sequence svg - 1 > sequence.svg
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap afterglow dot > events.dot
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap plot text length
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap multiplot svg length,arp.ptype > fields.svg
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap histogram text 16 1
rscapy chart-pcap fixtures/pcap/analysis-arp.pcap bandwidth text 250
rscapy pdfdump udp 1388232800080000 udp.pdf
rscapy psdump udp 1388232800080000 udp.ps
```

Graphs and charts return strings in Rhai and print to standard output in the CLI. SVG is standalone. Only `graph`, `conversations` and `afterglow` also support `dot`; Graphviz is optional for converting DOT, for example `dot -Tsvg events.dot -o events.svg`. Shell redirection with `>` can overwrite files, unlike the document exports below.

## Choose a view

The table uses `packets` from the first example. Each list method accepts a final format string. For `plot` and `diffplot`, a single string is the **field**, not the format: use `packets.plot("length", "svg")`. For `histogram` and `bandwidth`, a format alone selects the default size. Views marked `—` take no parameter.

| `chart-pcap` view | Parameter | Rhai example | Meaning |
|---|---|---|---|
| `plot` or `length` | Field, default `length` | `packets.plot("udp.sport")` | One value per zero-based list index. |
| `diffplot` | Field, default `length` | `packets.diffplot()` | Value at index `i` minus value at `i-1`, plotted at `i`. |
| `multiplot` | 1–8 comma-separated fields | `packets.multiplot(["length", "udp.sport"], "svg")` | Separate scales, same packet indices. Rhai takes an array, not a CSV string. |
| `histogram` | Positive integer bytes | `packets.histogram(16)` | Count sizes in inclusive ranges `0–15`, `16–31`, etc. Default width is `floor(max_length / 12) + 1`. |
| `protocols` | — | `packets.protocols()` | Count packets containing each protocol, once per packet even for repeated headers. Totals can exceed packet count. |
| `bandwidth` | Positive integer milliseconds, default `1000` | `packets.bandwidth(250, "svg")` | Bytes/s and packets/s, not bits/s. |
| `conversations` | — | `packets.conversations()` | Aggregate directed endpoint and transport tuples in first-seen list order, retaining counts and packet indices. |
| `timeline` | — | `packets.timeline()` | One chronological row per packet, including `no endpoints` rows. |
| `sequence` | — | `packets.sequence("svg")` | Group both directions by protocol and peer pair, keeping TCP/UDP ports attached to addresses. The first chronological sender is on the left. |
| `afterglow` | — | `packets.afterglow("dot")` | One source → event → destination path per addressed packet. Reuse addresses within each role, not across roles. |

For **layers**, use `pkt.graph()` or `graph-packet`, not `chart-pcap`. Repeated headers and trailing Raw data have separate nodes with byte offsets and sizes, not payload contents.

### Fields, gaps and time

- `length`, `len`, `size`, `packet.length` and `packet.len` mean current packet bytes, not original wire length or a header's length field. Histogram and bandwidth use the same byte count.
- Field identifiers accept 1–64 ASCII letters, digits, underscores, dots or hyphens. Use a public field name. Lookup prefers the exact stored spelling, then a case-insensitive match, then an alias. `udp.sport` searches only the first matching layer. An unqualified name searches stored keys across layers before trying aliases. For example, `RadioTap.RATE` reads the raw `Rate` field in 500 kb/s units (`12` means 6 Mb/s); `radiotap.dBm_AntSignal` reports the signed signal in dBm.
- Finite numeric values and booleans (`0`/`1`) are accepted. Missing, automatic or null values leave gaps (`·` and `NA` in text). A difference needs both adjacent values; it never bridges a gap. A field absent throughout a nonempty list, nonnumeric data or a nonfinite result causes an error.
- Integer samples and their adjacent differences retain individual units even for large counters. An integer difference with magnitude greater than `u128::MAX` returns an error. SVG panels share a label margin sized for the widest tick. Constant series have one tick; a floating-point range omits the midpoint if rounding would repeat an endpoint.
- Timeline, sequence and Afterglow sort by timestamp, preserving list order for ties. Labels retain original indices, absolute microseconds, elapsed microseconds from the earliest packet and byte counts. Bandwidth **does not sort**: timestamps must be nondecreasing. Intervals start at the first packet, include the left boundary and exclude the right. Even the last bin uses the full interval as divisor. Histogram and bandwidth retain empty intervening bins.
- Endpoint views use IPv4/IPv6 or IPv4 ARP addresses, with Ethernet or selected 802.11 management/data addresses as fallbacks. Wi-Fi uses transmitter → receiver (`addr2` → `addr1`). Conversations, sequence and Afterglow report skipped packets without usable endpoints. A decode failure is an error, not a skipped endpoint. Treat addresses, ports, timestamps and plotted values as sensitive.

## Printable field layouts

In Rhai, use fresh paths in an existing writable directory:

```rhai
let pkt = (IP("192.0.2.10", "192.0.2.20") / UDP(51000, 9000) / Raw("demo")).build();
pkt.pdfdump("packet-layout.pdf");
pkt.psdump("packet-layout.ps");
```

These methods write PDF or PostScript directly and return `()`. They inspect the current packet, not a chart. Each layer shows its byte offset and size; field rows give inclusive packet-relative `byte.bit` ranges, bit lengths and a bar scaled to the layer. Missing spans read `Location unknown`. Field values and payload bytes are omitted. Invalid geometry fails rather than drawing a misleading range.

Reports are limited to **22 rows per page** including layer headings, **32 pages** and **1 MiB** per document. The writer stages in the destination directory and refuses to replace an existing path. Choose new names before rerunning.

## Input and rendering limits

- PCAP/PCAPNG collection reads require a regular file of at most **64 MiB**, even for a prefix. Omit `COUNT` for a strict full read: more than **32 records** fails. Use `1`–`32` to request a prefix instead.
- List views accept at most **32 packets**, with at most **128 decoded headers per packet**. The layer graph also enforces 128 headers. Rhai chart strings are limited to **262,144 bytes**; reduce the prefix or number of series if necessary.
- Histogram and bandwidth allow **64 bins** each, counting empty bins. Increase the width or interval to fit. Protocol distribution allows **64 distinct protocol IDs**.

## Dracula graph panel

In the default workspace, **F5** populates the Rhai scope. **Alt+G** opens a read-only snapshot, not a live dashboard. Layers use the inspection target (`pkt` by default, or the variable named by `inspect_target`), otherwise the first list packet. Other views prefer a `PacketList` named `packets`, then a capture named `capture`, then the inspection target as a single packet. An existing `packets` takes precedence even after loading another `capture`.

Use **Tab / Shift+Tab** to cycle or **1–9** for layers, conversations, timeline, sequence, Afterglow, protocols, histogram, bandwidth and length, respectively. **Up/Down** select a row, **Left/Right** pan, **+/-** zoom and **0** resets zoom and pan. **Esc** or **Alt+G** closes the panel. Zoom changes spacing, not the data or bins. Close the panel and use Rhai for custom fields, widths or intervals. See [all keyboard and mouse controls](KEYBOARD_SHORTCUTS.md#graph-panel).

### Save from Dracula

With a valid graph or a dissection in browse mode, press **x**. **Tab** cycles formats: SVG for every graph, DOT also for layers, conversations and Afterglow; SVG or PNG for fields. Type a path including a lowercase extension matching the selection, for example `/tmp/packet-review.svg` in a trusted directory. Use **Backspace** to correct it, **Enter** to save or **Esc** to cancel. The parent must exist. Relative paths start at the application working directory, not the capture directory. Shell substitutions are not expanded. Success shows the absolute path. Existing destinations are refused.

Exports use the current data, not a screenshot of the viewport. The graph uses the same workspace selection as `InteractiveRuntime::graph_preview`; `graph_export(mode, format)` returns the corresponding string. Field exports use the working copy, including unapplied edits. They can contain sensitive bytes. For a renderer that omits SVG text, compare the same file with a second renderer such as librsvg. Install a monospace font for text rendering.

## Graphical packet dissection

Build or select a packet and press Alt+D.

The left pane groups decoded values by zero-based layer index. Press **Enter** to collapse or expand the selected layer. A byte click reopens its layer. Positions are shown as `byte.bit +length`; fields without a verified location show `unknown`.

### Edit a working copy

Run this offline example with **F5**, then press **Alt+D**:

```rhai
let pkt = (IP("192.0.2.1", "192.0.2.2") / UDP(51000, 9000) / Raw("demo")).build();
```

Select `dport`, press **e**, type `9001`, and press **Enter**. Use **d** to compare the original document with the working copy. Changed checksum bytes can appear alongside the port change. The comparison lists up to 4,096 changed positions, reports omitted positions and uses `--` for absent bytes. Press **Esc** to return, **u** to undo or **r** to redo. These actions use the document's bounded history, including edits made before opening the panel.

**w** applies the copy to the inspected variable. Closing without applying discards panel edits. Only unsigned fields supported by the existing raw IPv4/IPv6 structured editor can be changed. Unsupported edits leave the packet intact. Editing does not send packets.

With the dashboard visible, **Alt+D** opens the current recent, bookmarked or history record directly. Applying creates or replaces the workspace `selected_packet`, not the saved record. Truncated and undecodable records retain their captured bytes for read-only inspection. If no row is available, the panel does not substitute a previous workspace packet.

### Browse and export

Click a field or press **Up/Down** to highlight its captured bytes in both hex and ASCII. Nonprintable bytes appear as dots. The pane reduces the row width on smaller terminals.

Click either hex digit or the corresponding ASCII character to select its field. Click the same byte again to cycle through overlapping fields. For example, the first IPv4 byte `45` (ASCII `E`) contains both the version and header length. A click on an unmapped byte highlights only that byte and reports `No mapped field`. Offsets, separators and blank padding are not selectable.

Left and Right scroll the hexadecimal view.

Plus and minus change the bytes displayed per row.

The s key exports an SVG.

The p key exports a PNG.

Quick saves with **s** and **p** use `.local/dissection` under the application working directory.

The existing file is never overwritten.

Esc or Alt+D closes the panel.

A live-captured packet can be selected using Enter
in the existing capture dashboard before opening
the dissection panel.

Example:

    let pkt = (
        IP("192.0.2.10","192.0.2.20")
        / UDP(51000,9000)
        / Raw("RScapy")
    ).build();

    print(pkt.dissection());

    pkt.svgdump("packet.svg");

    pkt.pngdump("packet.png");

SVG and PNG use row-aligned arrows from protocol
fields to inclusive decimal byte ranges. Rows preview up to 12 covering bytes, not masked bit-field values. The full dump below uses hexadecimal offsets and ASCII.

The development build shortens layer names longer than 16 characters and field names longer than 24 characters with a middle ellipsis, keeping the final six characters visible. For exact names, use the inspector. If a viewer closes unexpectedly, keep the original file and check it in another viewer. A PNG export and a PNG rendered externally from a graph SVG use different rendering paths.

Bit ranges are zero-based. Shared-byte bit fields
can overlap the same hexadecimal cell.

Unknown field locations are not inferred.

If protocol decoding fails, raw bytes are retained.

Single graphical exports are limited to 4096 bytes
and 512 displayed field definitions.

Oversized exports return a clear error without
changing the packet.

PNG rendering uses the Rust resvg library.

SVG and PNG include actual captured bytes and
may expose confidential packet contents.

The existing metadata-only PDF and PostScript
exports retain their existing behavior.

The graphical view is an offline analysis tool.
