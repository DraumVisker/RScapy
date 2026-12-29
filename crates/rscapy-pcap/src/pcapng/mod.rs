use std::{
    fs::File,
    io::{self, BufReader, Read},
    path::Path,
};

use crate::reader::{CaptureRecord, read_capture};

/// Read PCAPNG files supported by the installed libpcap.
pub fn read_pcapng(
    path: &Path,
    max_packets: usize,
    max_bytes: usize,
) -> Result<Vec<CaptureRecord>, String> {
    read_capture(path, max_packets, max_bytes)
}

// libpcap exposes packet data and timestamps but omits the interface number.
// Walk only the requested prefix, checking block boundaries and packet lengths
// against the records it returned. Never allocate from a block length.
pub(crate) fn collection_interfaces(
    file: File,
    mut remaining: u64,
    records: &[CaptureRecord],
) -> io::Result<Vec<u32>> {
    const SECTION: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid PCAPNG interface metadata",
        )
    };
    let mut ids = Vec::new();
    if records.is_empty() {
        return Ok(ids);
    }

    let mut input = BufReader::new(file);
    let mut little = true;
    let mut interfaces = 0u32;
    let mut base = 0;
    let mut first = true;
    while let Some(record) = records.get(ids.len()) {
        let mut header = [[0; 4]; 3];
        input.read_exact(header.as_flattened_mut())?;
        let [tag, length, value] = header;
        if tag == SECTION {
            little = match u32::from_le_bytes(value) {
                0x1a2b3c4d => true,
                0x4d3c2b1a => false,
                _ => return Err(invalid()),
            };
            // Interface numbers restart at zero in every section. Export into
            // one section, keeping different source interfaces distinct.
            base = interfaces;
        } else if first {
            return Ok(ids); // Classic PCAP has only one interface.
        }
        first = false;
        let word = if little {
            u32::from_le_bytes
        } else {
            u32::from_be_bytes
        };
        let size = word(length);
        remaining = remaining.checked_sub(u64::from(size)).ok_or_else(invalid)?;
        if size < 12 || !size.is_multiple_of(4) {
            return Err(invalid());
        }
        let kind = word(tag);
        let mut consumed = 12;
        match kind {
            0x0a0d0d0a if size < 28 => return Err(invalid()),
            1 => {
                if size < 20 {
                    return Err(invalid());
                }
                interfaces = interfaces.checked_add(1).ok_or_else(invalid)?;
            }
            2 | 3 | 6 => {
                let id = if kind == 3 {
                    // A Simple Packet Block implicitly uses interface zero.
                    if size < 16 || word(value) != record.original_length {
                        return Err(invalid());
                    }
                    0
                } else {
                    if size < 32 {
                        return Err(invalid());
                    }
                    let mut fields = [[0; 4]; 4];
                    input.read_exact(fields.as_flattened_mut())?;
                    consumed += 16;
                    if word(fields[2]) != record.captured_length
                        || word(fields[3]) != record.original_length
                    {
                        return Err(invalid());
                    }
                    // Obsolete Packet Blocks use a 16-bit ID followed by drops.
                    match (kind, little) {
                        (2, true) => word(value) & 0xffff,
                        (2, false) => word(value) >> 16,
                        _ => word(value),
                    }
                };
                let id = base.checked_add(id).ok_or_else(invalid)?;
                if id >= interfaces || record.captured_length > size - consumed - 4 {
                    return Err(invalid());
                }
                ids.push(id);
            }
            _ => {}
        }
        if size == 12 {
            if value != length {
                return Err(invalid());
            }
        } else {
            input.seek_relative(i64::from(size - consumed - 4))?;
            let mut trailer = [0; 4];
            input.read_exact(&mut trailer)?;
            if trailer != length {
                return Err(invalid());
            }
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[test]
    fn simple_packet_block_requires_space_for_length_and_trailer() {
        let mut writer = crate::ngwriter::PcapNgWriter::new(tempfile::tempfile().unwrap()).unwrap();
        writer.add_interface(1, 65535).unwrap();
        let mut file = writer.finish().unwrap();
        // A 12-byte block has a trailer but no original-length field.
        for word in [3u32, 12, 12] {
            file.write_all(&word.to_le_bytes()).unwrap();
        }
        let size = file.metadata().unwrap().len();
        file.rewind().unwrap();
        let record = CaptureRecord {
            seconds: 0,
            microseconds: 0,
            original_length: 12,
            captured_length: 12,
            link_type: 1,
            data: vec![0; 12],
        };
        assert_eq!(
            collection_interfaces(file, size, &[record])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
