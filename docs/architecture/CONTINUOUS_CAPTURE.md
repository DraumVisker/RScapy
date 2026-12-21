
# Continuous Disk-first Capture

The continuous capture worker runs independently
from the visible terminal workspace.

Frames delivered by libpcap are serialized to
PCAPNG before entering the display cache.

The decoder is not required for storage.

The application preserves malformed network
content, unknown protocols and truncated frames.

The original and captured lengths are retained.

The display cache retains 512 recent records.

Eviction from the display cache does not delete
the corresponding stored packet.

The output archive is created without overwrite.

No automatic archive deletion is performed.

By default no storage quota applies. Set total byte and file limits in the dashboard or `ArchivePolicy` to stop recording rather than deleting old files. Rotation by size, packet count or elapsed time starts a new segment on the next matching append. Byte limits include PCAPNG framing.

Received and saved counters are separate.

A write failure terminates capture.

The archive is synchronized during finalization.

Kernel drop counters are reported where available.

Zero packet loss cannot be guaranteed.

Cancellation is cooperative.

The worker is joined during graceful shutdown.

Device setup or storage operations may delay shutdown.

The display cache can retain approximately 128 MiB
of packet data at the configured snapshot length.

With the SDK `pcap` feature, `CaptureEngine` manages independent jobs by ID. `CaptureProfile` pairs configuration and policy. `CaptureStream` can supply bounded offline input to `start_from_source` without opening a network device. `PcapWriter` writes classic PCAP; `CaptureArchive` writes PCAPNG. `ArchiveReader::open` builds a temporary disk index over a specified number of RScapy segments. `recover` can ignore an incomplete final block without modifying the originals.

The [dashboard controls](../../crates/rscapy-tui/LIVE_DASHBOARD.md) include display-only filters, bookmarks, live rates and metrics export. The dashboard cache is separate from the SDK archive index. The **h** history view calls `ArchiveReader::snapshot` with the segment count and saved record count from a single statistics sample. A background reader indexes only that prefix, even if new blocks arrive. It uses a temporary disk index and allows one outstanding read. Closing history requests cancellation between blocks; an operating-system read already in progress may take longer.
