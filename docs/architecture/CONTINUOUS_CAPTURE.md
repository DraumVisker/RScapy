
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

Capture files can grow without an automatic
storage quota. Operators must monitor disk usage.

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

Historical random access, protocol statistics,
display filtering, capture profiles and rotation
remain future improvements.
