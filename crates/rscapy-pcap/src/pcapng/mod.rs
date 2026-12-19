use std::path::Path;

use crate::reader::{CaptureRecord, read_capture};

/// Read PCAPNG files supported by the installed libpcap.
pub fn read_pcapng(
    path: &Path,
    max_packets: usize,
    max_bytes: usize,
) -> Result<Vec<CaptureRecord>, String> {
    read_capture(path, max_packets, max_bytes)
}
