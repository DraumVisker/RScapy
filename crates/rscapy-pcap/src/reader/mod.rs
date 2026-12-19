use std::path::Path;

#[derive(Debug, Clone)]
pub struct CaptureRecord {
    pub seconds: i64,
    pub microseconds: i64,
    pub original_length: u32,
    pub captured_length: u32,
    pub link_type: i32,
    pub data: Vec<u8>,
}

pub fn read_capture(
    path: &Path,
    max_packets: usize,
    max_bytes: usize,
) -> Result<Vec<CaptureRecord>, String> {
    if max_packets == 0 || max_bytes == 0 {
        return Err("Invalid capture limits".into());
    }

    let mut capture = pcap::Capture::from_file(path).map_err(|error| error.to_string())?;

    let link_type = capture.get_datalink().0;

    let mut records = Vec::new();
    let mut total = 0usize;

    while records.len() < max_packets {
        let packet = match capture.next_packet() {
            Ok(packet) => packet,
            Err(pcap::Error::NoMorePackets) => break,
            Err(error) => return Err(error.to_string()),
        };

        total = total
            .checked_add(packet.data.len())
            .ok_or_else(|| "Capture size overflow".to_string())?;

        if total > max_bytes {
            return Err("Capture memory limit exceeded".into());
        }

        records.push(CaptureRecord {
            seconds: packet.header.ts.tv_sec,
            microseconds: packet.header.ts.tv_usec,
            original_length: packet.header.len,
            captured_length: packet.header.caplen,
            link_type,
            data: packet.data.to_vec(),
        });
    }

    Ok(records)
}
