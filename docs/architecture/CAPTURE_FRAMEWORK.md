
# Capture Framework

Version: 0.7.0-alpha.8

Native CaptureCollection preserves captured bytes,
timestamps, original length and data-link type.

Maximum collection: 32 records and 2097120 bytes.

The scripting API is available from the default
Dracula TUI without startup arguments.

    rdpcap(path)
    wrpcap(path, capture)
    wrpcapng(path, capture)
    sniff(iface, filter, count, timeout_ms)

Historical shortcut: F11 previously displayed the capture variable. See the [current shortcuts](../KEYBOARD_SHORTCUTS.md).

Use capture.get(index) to extract a native packet.

Edit the native packet with existing manipulation APIs.

Use capture.replace(index, packet) to write the
edited packet back into the collection.

Export requires a new destination file.

A failed export can leave a partial output file.

The initial writer supports one link type.

PCAPNG metadata beyond the supported record fields
is not preserved.

The live backend is non-promiscuous and non-blocking.

Live capture requires explicit one-shot permission.

The synchronous TUI capture window is limited
to 2000 milliseconds after interface setup.

The library accepts an atomic cancellation token.

Interactive TUI cancellation remains pending.

Live request/response remains pending.

No automatic privileged operations are performed.
