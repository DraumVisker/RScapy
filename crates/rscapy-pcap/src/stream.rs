//! Bounded offline PCAP and single-link PCAPNG input, and classic PCAP output.
//! For streaming PCAPNG output use [`crate::archive::CaptureArchive`].

use crate::{
    continuous::{CaptureEvent, CaptureSource},
    reader::CaptureRecord,
};
use rscapy_core::linktype::CaptureLinkTypes;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    iter::FusedIterator,
    path::Path,
};

const MAX_CAPTURE: u32 = 16 * 1024 * 1024;

/// One owned record at a time. Limits apply to packets and cumulative captured
/// payload bytes, not file headers or libpcap's internal parsing buffers.
pub struct CaptureStream {
    capture: pcap::Capture<pcap::Offline>,
    link_type: i32,
    remaining_packets: usize,
    remaining_bytes: usize,
}

impl CaptureStream {
    /// Both limits must be positive. The packet limit ends iteration normally;
    /// a packet exceeding the remaining byte budget returns one terminal error.
    /// Input must be a regular file, not a pipe or libpcap's stdin sentinel.
    pub fn open(path: &Path, max_packets: usize, max_bytes: usize) -> Result<Self, String> {
        if max_packets == 0 || max_bytes == 0 {
            return Err("Invalid capture limits".into());
        }
        let path = std::path::absolute(path).map_err(|e| e.to_string())?;
        if !path.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("Expected a regular capture file".into());
        }
        let capture = pcap::Capture::from_file(path).map_err(|e| e.to_string())?;
        Ok(Self {
            link_type: capture.get_datalink().0,
            capture,
            remaining_packets: max_packets,
            remaining_bytes: max_bytes,
        })
    }

    /// Native libpcap datalink ID, suitable for `PcapWriter::create`.
    pub fn link_type(&self) -> i32 {
        self.link_type
    }

    fn read_record(&mut self) -> Result<Option<CaptureRecord>, String> {
        let packet = match self.capture.next_packet() {
            Ok(packet) => packet,
            Err(pcap::Error::NoMorePackets) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let header = packet.header;
        if header.caplen > MAX_CAPTURE
            || header.caplen > header.len
            || header.caplen as usize != packet.data.len()
            || !(0..1_000_000).contains(&header.ts.tv_usec)
        {
            return Err("Invalid capture record".into());
        }
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(packet.data.len())
            .ok_or("Capture byte limit exceeded")?;
        Ok(Some(CaptureRecord {
            seconds: header.ts.tv_sec,
            microseconds: header.ts.tv_usec,
            original_length: header.len,
            captured_length: header.caplen,
            link_type: self.link_type,
            data: packet.data.to_vec(),
        }))
    }
}

impl Iterator for CaptureStream {
    type Item = Result<CaptureRecord, String>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_packets == 0 {
            return None;
        }
        let result = self.read_record();
        if matches!(result, Ok(Some(_))) {
            self.remaining_packets -= 1;
        } else {
            self.remaining_packets = 0;
        }
        result.transpose()
    }
}

impl FusedIterator for CaptureStream {}

impl CaptureSource for CaptureStream {
    fn link_type(&self) -> i32 {
        self.link_type
    }

    fn poll(&mut self) -> Result<CaptureEvent, String> {
        Ok(match self.next().transpose()? {
            Some(record) => CaptureEvent::Record(record),
            None => CaptureEvent::End,
        })
    }
}

/// Exclusive-create, little-endian classic PCAP (2.4, microsecond precision).
/// Writes directly to the destination; a failed write may leave a partial tail.
pub struct PcapWriter {
    file: File,
    link: u16,
    snaplen: u32,
    failed: bool,
}

fn write_error(e: io::Error) -> String {
    format!("PCAP write failed: {e}")
}

impl PcapWriter {
    pub fn create(path: &Path, link_type: i32, snaplen: u32) -> Result<Self, String> {
        Self::create_with_links(path, link_type, snaplen, &CaptureLinkTypes::default())
    }

    /// Like collection exports, allow additional registered link types.
    pub fn create_with_links(
        path: &Path,
        link_type: i32,
        snaplen: u32,
        links: &CaptureLinkTypes,
    ) -> Result<Self, String> {
        let link = links.file_id(link_type)?;
        if !(1..=MAX_CAPTURE).contains(&snaplen) {
            return Err("Invalid PCAP snaplen".into());
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| format!("Cannot create PCAP: {e}"))?;
        let mut header = [0; 24];
        header[..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        header[4..6].copy_from_slice(&2u16.to_le_bytes());
        header[6..8].copy_from_slice(&4u16.to_le_bytes());
        header[16..20].copy_from_slice(&snaplen.to_le_bytes());
        header[20..].copy_from_slice(&u32::from(link).to_le_bytes());
        file.write_all(&header).map_err(write_error)?;
        Ok(Self {
            file,
            link,
            snaplen,
            failed: false,
        })
    }

    /// Reject bad metadata without writing any part of the record. An I/O
    /// error permanently stops the writer to avoid appending after a torn block.
    pub fn append(&mut self, record: &CaptureRecord) -> Result<(), String> {
        if self.failed {
            return Err("PCAP writer stopped after a write error".into());
        }
        if record.link_type != i32::from(self.link) && !(self.link == 101 && record.link_type == 12)
        {
            return Err("PCAP link type mismatch".into());
        }
        let seconds =
            u32::try_from(record.seconds).map_err(|_| "PCAP requires a 32-bit timestamp")?;
        if !(0..1_000_000).contains(&record.microseconds)
            || record.captured_length as usize != record.data.len()
            || record.captured_length > record.original_length
            || record.captured_length > self.snaplen
        {
            return Err("Invalid PCAP record".into());
        }
        let mut header = [0; 16];
        for (field, value) in header.as_chunks_mut::<4>().0.iter_mut().zip([
            seconds,
            record.microseconds as u32,
            record.captured_length,
            record.original_length,
        ]) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        self.failed = true;
        self.file.write_all(&header).map_err(write_error)?;
        self.file.write_all(&record.data).map_err(write_error)?;
        self.failed = false;
        Ok(())
    }

    pub fn finish(self) -> Result<(), String> {
        self.file.sync_all().map_err(write_error)?;
        if self.failed {
            return Err("PCAP file may contain an incomplete record".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::CaptureArchive;
    use std::fs;

    fn record(byte: u8) -> CaptureRecord {
        CaptureRecord {
            seconds: 1_700_000_000,
            microseconds: 999_999,
            original_length: 90,
            captured_length: 3,
            link_type: 1,
            data: vec![byte; 3],
        }
    }

    fn pair(path: &Path) {
        let mut writer = PcapWriter::create(path, 1, 64).unwrap();
        writer.append(&record(1)).unwrap();
        writer.append(&record(2)).unwrap();
        writer.finish().unwrap();
    }

    #[test]
    fn classic_round_trip_and_source_share_one_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pair.pcap");
        pair(&path);
        let mut stream = CaptureStream::open(&path, 3, 6).unwrap();
        assert_eq!(stream.link_type(), 1);
        let first = stream.next().unwrap().unwrap();
        assert_eq!(
            (first.seconds, first.microseconds),
            (1_700_000_000, 999_999)
        );
        assert_eq!((first.captured_length, first.original_length), (3, 90));
        let source: &mut dyn CaptureSource = &mut stream;
        assert_eq!(source.link_type(), 1);
        assert!(matches!(source.poll(), Ok(CaptureEvent::Record(r)) if r.data == [2; 3]));
        assert_eq!(first.data, [1; 3]);
        assert!(matches!(source.poll(), Ok(CaptureEvent::End)));
        assert!(stream.next().is_none());
    }

    #[test]
    fn reads_single_link_archive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.pcapng");
        let mut archive = CaptureArchive::create(&path, 1, 64, Default::default()).unwrap();
        archive.append(&record(3)).unwrap();
        archive.finish().unwrap();
        let mut stream = CaptureStream::open(&path, 2, 3).unwrap();
        let item = stream.next().unwrap().unwrap();
        assert_eq!(item.data, [3; 3]);
        assert_eq!(
            (item.link_type, item.original_length, item.microseconds),
            (1, 90, 999_999)
        );
        assert!(stream.next().is_none());
    }

    #[test]
    fn limits_and_errors_are_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("limits.pcap");
        pair(&path);
        assert!(CaptureStream::open(&path, 0, 3).is_err());
        assert!(CaptureStream::open(&path, 1, 0).is_err());
        let mut stream = CaptureStream::open(&path, 1, 3).unwrap();
        assert!(stream.next().unwrap().is_ok());
        assert!(stream.next().is_none());
        let mut stream = CaptureStream::open(&path, 2, 5).unwrap();
        assert!(stream.next().unwrap().is_ok());
        assert!(stream.next().unwrap().is_err());
        assert!(stream.next().is_none());
        let mut bytes = fs::read(&path).unwrap();
        bytes.pop();
        fs::write(&path, bytes).unwrap();
        let mut stream = CaptureStream::open(&path, 3, 6).unwrap();
        assert!(matches!(stream.poll(), Ok(CaptureEvent::Record(_))));
        assert!(stream.poll().is_err());
        assert!(matches!(stream.poll(), Ok(CaptureEvent::End)));
    }

    #[test]
    fn exclusive_private_creation_and_validation_before_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private.pcap");
        assert!(PcapWriter::create(&path, 1, 0).is_err());
        assert!(PcapWriter::create(&path, -1, 64).is_err());
        assert!(!path.exists());
        let mut writer = PcapWriter::create(&path, 1, 3).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        for bad in [
            CaptureRecord {
                seconds: -1,
                ..record(0)
            },
            CaptureRecord {
                seconds: i64::from(u32::MAX) + 1,
                ..record(0)
            },
            CaptureRecord {
                microseconds: 1_000_000,
                ..record(0)
            },
            CaptureRecord {
                captured_length: 2,
                ..record(0)
            },
            CaptureRecord {
                original_length: 2,
                ..record(0)
            },
            CaptureRecord {
                link_type: 12,
                ..record(0)
            },
            CaptureRecord {
                captured_length: 4,
                data: vec![0; 4],
                ..record(0)
            },
        ] {
            assert!(writer.append(&bad).is_err());
        }
        assert_eq!(path.metadata().unwrap().len(), 24);
        writer.append(&record(4)).unwrap();
        writer.finish().unwrap();
        let before = fs::read(&path).unwrap();
        assert_eq!(before.len(), 43);
        assert!(PcapWriter::create(&path, 1, 3).is_err());
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn raw_ip_uses_portable_file_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raw.pcap");
        let mut writer = PcapWriter::create(&path, 12, 64).unwrap();
        writer
            .append(&CaptureRecord {
                link_type: 12,
                ..record(1)
            })
            .unwrap();
        writer.finish().unwrap();
        assert_eq!(fs::read(path).unwrap()[20..24], 101u32.to_le_bytes());
    }
}
