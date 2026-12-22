# Live capture dashboard

Open or hide the dashboard with **Ctrl+Shift+C** or **Ctrl+Shift+B**. **Esc** backs out of the current view, then backgrounds the dashboard. Hiding, filtering, pausing and freezing never stop capture. **Ctrl+X** requests a stop; **F10** exits the workspace.

## Recording

**Ctrl+Shift+S** (or **s** in the dashboard) opens settings when capture is stopped. Use **Tab/Shift+Tab** to move between fields, **Up/Down** to select an interface, and **Backspace** to edit. Choose a new `.pcapng` path in a trusted directory. The capture BPF determines which frames are delivered for recording; blank accepts all. **F12** toggles network permission; **Enter** starts when armed.

Optional positive integers: maximum archive bytes, rotation bytes per file, rotation packets per file, maximum files. Blank leaves a limit unset. Byte limits include PCAPNG overhead. Use a rotation size large enough for a whole frame and headers. File count limits segment creation, not packet count. Quotas do not delete old files or cycle over them. Check the dashboard for storage or quota errors.

## Reading the dashboard

- **−/+** or **[/]**: change the chart window (10, 30, 60 or 300 seconds). Each chart shows the latest one-second count and the window peak. The rightmost second may be partial. Each chart scales independently; when space is short, each column shows the maximum of its group of seconds. Bandwidth is captured bytes/s, not wire bits/s. The size bins are separate counts, with inclusive upper bounds.
- **f**: freeze/resume the metrics snapshot, not the live status, archive counters or packet list. **j** (JSON) and **c** (CSV) write the current snapshot, including when frozen, to a new `metrics-*` file in `.local/captures/`. They use the full metrics history available to the serializer, not just the visible window. They do not export packet contents.
- **Space**: pause/resume recent rows. **Up/Down**, **PgUp/PgDn** (10 rows), **Home/End** select and pause. Resume to follow the newest match. **Enter** opens raw bytes and attempts to set `selected_packet` in the editor. Navigation scrolls the bytes; **Esc** returns to the paused selection.
- **b** toggles a bookmark on the selected packet. **B** switches between recent rows and bookmarks. Up to 64 bookmarks retain packet data in memory beyond recent-buffer eviction. They are cleared on a new capture or exit.
- **/** edits a display-only filter on recent rows or bookmarks. **Enter** applies, **Esc** cancels, **Ctrl+U** then **Enter** clears. Combine terms with spaces (AND), e.g. `len>=128 cap<512 dlt=1 seq!=7 truncated`. `len` is original bytes, `cap` captured bytes, `dlt` numeric link type, `seq` packet number, `truncated` means `cap<len`. Operators: `=`, `==`, `!=`, `<`, `<=`, `>`, `>=`. No spaces inside a term. This is not BPF or an archive search. It never changes recording, metrics or exports.

## Browse saved packets during recording

Press **h** from the packet list to index the saved records across all current segments. This background operation uses temporary disk space (12 bytes per saved packet, outside the capture quota). It does not stop recording. The history snapshot covers the whole archive at the time you press **h**, independent of display filters, bookmarks and the recent 512 rows. Leave the archive files in place.

- **Left/Right** move one packet; **PageUp/PageDown** move 100; **Home/End** jump to the first/last packet in the snapshot. **Up/Down** scroll the selected bytes.
- **Enter** attempts to copy the displayed record into `selected_packet`. Check the confirmation: a failed import leaves the previous selection unchanged. **Esc** exits history or cancels indexing. Reopen with **h** to include newly saved packets.
- Example: after recording 600 packets, press **h**, **Home**, then **Enter** to inspect packet 1 even though it has left the recent cache. After confirmation, return to the editor and run `print(selected_packet.summary());`. Editing this copy does not change the original recording. This is not inline interception or forwarding.

For the full set of hints and charts use at least 80×24. Smaller terminals may hide details.

## Edit a copy during recording

Select a supported record with **Enter**, then return to the editor. `selected_packet` is a copy, not a reference into the archive. For a complete raw IPv4/UDP record with UDP at layer 1, this offline example changes the destination port and checks the result without sending traffic:

```rhai
selected_packet.setfieldval(1, "dport", 9001);
selected_packet.normalize();
send_memory(selected_packet)
```

Expect a `MEMORY` report. Check the layer layout first. Raw IP normalization is not an Ethernet repair operation. Never assume a truncated capture can be reconstructed. The send functions use the current bytes, not a preview or an implicit rebuild.

Experimental background transmission (live acceptance pending): for authorized live work only, `send_async(packet)` uses the Linux raw IPv4 backend and `sendp_async(packet, iface)` uses the Ethernet backend. The existing `send` and `sendp` remain synchronous. Each live attempt requires a separate **F12** authorization, consumed even on validation or busy-slot errors. Capture authorization does not authorize a send. While recording, a fresh F12 grant permits only one background send. Synchronous live sends and additional live capture calls remain blocked and consume the grant if attempted.

One background submission per runtime can be outstanding, including an unread result. A submission copies at most 65,535 bytes. Poll `send_status()` for `Pending`, a backend report or `Failed: ...`. Reading a terminal result frees the slot; the next poll returns `Idle`. Submission is not backend acceptance, and acceptance is not delivery. There are no retries. An accepted job cannot be recalled by disarming or stopping capture. Closing the runtime waits for the worker, which may take as long as the OS backend call.

`Stalls` counts full recorder-queue events, not lost frames. `Drops` reports the last available kernel count or `?` when unavailable. Compare RX and Saved after shutdown and check any storage errors. A full queue applies backpressure; the kernel can still drop traffic.
