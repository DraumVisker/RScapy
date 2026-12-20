use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use crate::{
    collection::{CaptureCollection, MAX_RECORDS},
    reader::CaptureRecord,
};

pub const MAX_TIMEOUT_MS: u64 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureEnd {
    CountReached,
    Timeout,
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct LiveCaptureResult {
    pub capture: CaptureCollection,
    pub end: CaptureEnd,
}

pub fn validate_limits(count: usize, timeout_ms: u64) -> Result<(), String> {
    if !(1..=MAX_RECORDS).contains(&count) || !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err("Capture requires 1..32 packets and 1..2000 ms".into());
    }

    Ok(())
}

pub fn capture(
    interface: &str,
    filter: &str,
    count: usize,
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> Result<LiveCaptureResult, String> {
    validate_limits(count, timeout_ms)?;

    if interface.is_empty()
        || interface.len() > 15
        || matches!(interface, "any" | "." | "..")
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 45 | 46 | 95))
        || filter.len() > 1024
        || filter.contains(char::from(0))
    {
        return Err("Invalid interface or filter".into());
    }

    let mut collection = CaptureCollection::default();

    if cancel.load(Ordering::Acquire) {
        return Ok(LiveCaptureResult {
            capture: collection,
            end: CaptureEnd::Cancelled,
        });
    }

    let mut handle = pcap::Capture::from_device(interface)
        .map_err(|error| error.to_string())?
        .promisc(false)
        .snaplen(65535)
        .timeout(10)
        .open()
        .map_err(|error| error.to_string())?
        .setnonblock()
        .map_err(|error| error.to_string())?;

    if !filter.is_empty() {
        handle
            .filter(filter, true)
            .map_err(|error| error.to_string())?;
    }

    let link_type = handle.get_datalink().0;

    let start = Instant::now();

    let timeout = Duration::from_millis(timeout_ms);

    let end = loop {
        if cancel.load(Ordering::Acquire) {
            break CaptureEnd::Cancelled;
        }

        if collection.len() >= count {
            break CaptureEnd::CountReached;
        }

        if start.elapsed() >= timeout {
            break CaptureEnd::Timeout;
        }

        match handle.next_packet() {
            Ok(packet) => {
                collection.push(CaptureRecord {
                    seconds: packet.header.ts.tv_sec,
                    microseconds: packet.header.ts.tv_usec,
                    original_length: packet.header.len,
                    captured_length: packet.header.caplen,
                    link_type,
                    data: packet.data.to_vec(),
                })?;
            }

            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_millis(2));
            }

            Err(error) => {
                return Err(error.to_string());
            }
        }
    };

    Ok(LiveCaptureResult {
        capture: collection,
        end,
    })
}
