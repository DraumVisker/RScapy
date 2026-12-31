use rscapy_core::linktype::CaptureLinkTypes;
use std::{io::Write, path::Path};

use crate::{
    ngwriter::{MAX_INTERFACES, PcapNgWriter},
    reader::{CaptureRecord, read_capture},
    writer::{publish, stage},
};

pub const MAX_RECORDS: usize = 32;

pub const MAX_CAPTURE_BYTES: usize = MAX_RECORDS * 65535;

#[derive(Debug, Clone, Default)]
pub struct CaptureCollection {
    records: Vec<CaptureRecord>,
    bytes: usize,
    // Missing trailing entries (plain pushes and classic PCAP) mean interface zero.
    interface_ids: Vec<u32>,
}

impl CaptureCollection {
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn records(&self) -> &[CaptureRecord] {
        &self.records
    }

    pub fn get(&self, index: usize) -> Result<&CaptureRecord, String> {
        self.records
            .get(index)
            .ok_or_else(|| "Capture index out of bounds".into())
    }

    fn validate(record: &CaptureRecord) -> Result<(), String> {
        if record.data.len() > 65535
            || record.data.len() != record.captured_length as usize
            || record.original_length < record.captured_length
            || record.seconds < 0
            || !(0..1_000_000).contains(&record.microseconds)
        {
            return Err("Invalid capture record".into());
        }

        Ok(())
    }

    pub fn push(&mut self, record: CaptureRecord) -> Result<(), String> {
        Self::validate(&record)?;

        if self.len() >= MAX_RECORDS {
            return Err("Capture record capacity exceeded".into());
        }

        let bytes = self
            .bytes
            .checked_add(record.data.len())
            .ok_or("Capture size overflow")?;

        if bytes > MAX_CAPTURE_BYTES {
            return Err("Capture byte capacity exceeded".into());
        }

        self.records.push(record);
        self.bytes = bytes;

        Ok(())
    }

    /// Append a copy of one record, retaining its PCAPNG interface number.
    /// Use this for selections from a single capture. Numbers from unrelated
    /// captures may refer to different interfaces and are not remapped.
    pub fn push_from(&mut self, source: &Self, index: usize) -> Result<(), String> {
        let next = self.len();
        self.push(source.get(index)?.clone())?;
        if let Some(&id) = source.interface_ids.get(index) {
            self.interface_ids.resize(next, 0);
            self.interface_ids.push(id);
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        // Read one extra record to reject oversized collections instead of silently truncating.
        Self::read_bounded(path, MAX_RECORDS + 1)
    }

    /// Explicitly read just the first `count` records of a larger capture.
    pub fn read_prefix(path: &Path, count: usize) -> Result<Self, String> {
        if !(1..=MAX_RECORDS).contains(&count) {
            return Err(format!("Capture count must be between 1 and {MAX_RECORDS}"));
        }
        Self::read_bounded(path, count)
    }

    fn read_bounded(path: &Path, limit: usize) -> Result<Self, String> {
        let path = std::path::absolute(path).map_err(|error| error.to_string())?;
        let metadata = path.metadata().map_err(|error| error.to_string())?;

        if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
            return Err("Expected a regular capture file up to 64 MiB".into());
        }

        // Keep the metadata walk on the original file, even if the name is
        // replaced. Reject changes observed during libpcap's separate read.
        let file = std::fs::File::open(&path).map_err(|error| error.to_string())?;
        let opened = file.metadata().map_err(|error| error.to_string())?;
        if !opened.is_file() || opened.len() != metadata.len() {
            return Err("Capture changed while opening file".into());
        }
        let records = read_capture(&path, limit, MAX_CAPTURE_BYTES + 65535)?;
        let mut collection = Self::default();
        for record in records {
            collection.push(record)?;
        }
        collection.interface_ids =
            crate::pcapng::collection_interfaces(file, opened.len(), &collection.records)
                .map_err(|error| error.to_string())?;

        let current = path.metadata().map_err(|error| error.to_string())?;
        if current.len() != opened.len() || current.modified().ok() != opened.modified().ok() {
            return Err("Capture changed while reading records".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (opened.dev(), opened.ino()) != (current.dev(), current.ino()) {
                return Err("Capture was replaced while reading records".into());
            }
        }

        Ok(collection)
    }

    pub fn replace_bytes(&mut self, index: usize, data: Vec<u8>) -> Result<(), String> {
        let old = self.get(index)?;

        if old.captured_length != old.original_length {
            return Err("Cannot replace a truncated frame".into());
        }

        if data.is_empty() || data.len() > 65535 {
            return Err("Invalid replacement size".into());
        }

        let bytes = self.bytes - old.data.len() + data.len();

        if bytes > MAX_CAPTURE_BYTES {
            return Err("Capture byte capacity exceeded".into());
        }

        let record = &mut self.records[index];

        record.captured_length = data.len() as u32;

        record.original_length = record.captured_length;

        record.data = data;

        self.bytes = bytes;

        Ok(())
    }

    pub fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Capture: {} packets | {} captured bytes",
                self.len(),
                self.bytes,
            ),
            "Index | Timestamp | Link | Captured / Original".into(),
        ];

        for (index, record) in self.records.iter().enumerate() {
            lines.push(format!(
                "{} | {}.{:06} | {} | {} / {}",
                index,
                record.seconds,
                record.microseconds,
                record.link_type,
                record.captured_length,
                record.original_length,
            ));
        }

        lines.join(&char::from(10).to_string())
    }

    pub fn write_pcap(&self, path: &Path) -> Result<(), String> {
        self.write_pcap_with_links(path, &CaptureLinkTypes::default())
    }

    /// Export with the additional link types registered by the caller.
    pub fn write_pcap_with_links(
        &self,
        path: &Path,
        links: &CaptureLinkTypes,
    ) -> Result<(), String> {
        let first = self.records.first().ok_or("Cannot export empty capture")?;
        let link_type = links.file_id(first.link_type)?;
        if self.interface_ids.iter().any(|&id| id != 0) {
            return Err("Classic PCAP cannot preserve interface IDs; use PCAPNG".into());
        }

        for record in &self.records {
            Self::validate(record)?;

            if links.file_id(record.link_type)? != link_type || record.seconds > i64::from(u32::MAX)
            {
                return Err("PCAP requires a single link type and 32-bit timestamp".into());
            }
        }

        let mut file = stage(path)?;

        let result = (|| -> std::io::Result<()> {
            file.write_all(&0xa1b2c3d4_u32.to_le_bytes())?;

            file.write_all(&2_u16.to_le_bytes())?;

            file.write_all(&4_u16.to_le_bytes())?;

            file.write_all(&[0; 8])?;

            file.write_all(&65535_u32.to_le_bytes())?;

            file.write_all(&u32::from(link_type).to_le_bytes())?;

            for record in &self.records {
                for value in [
                    record.seconds as u32,
                    record.microseconds as u32,
                    record.captured_length,
                    record.original_length,
                ] {
                    file.write_all(&value.to_le_bytes())?;
                }

                file.write_all(&record.data)?;
            }

            Ok(())
        })();

        result.map_err(|error| format!("PCAP write failed: {error}"))?;
        publish(file, path)
    }

    pub fn write_pcapng(&self, path: &Path) -> Result<(), String> {
        self.write_pcapng_with_links(path, &CaptureLinkTypes::default())
    }

    /// Retain the source interface numbers within a single link type. Multiple
    /// sections are combined in declaration order. Interface options are omitted.
    pub fn write_pcapng_with_links(
        &self,
        path: &Path,
        links: &CaptureLinkTypes,
    ) -> Result<(), String> {
        let file = self.encode_pcapng(links, || stage(path))?;
        publish(file, path)
    }

    /// Write one PCAPNG section to an existing sink, retaining interface IDs.
    /// All records are validated before the first write. Unlike path exports,
    /// a failed sink can contain a partial section.
    pub fn write_pcapng_to(
        &self,
        output: impl Write,
        links: &CaptureLinkTypes,
    ) -> Result<(), String> {
        self.encode_pcapng(links, || Ok(output)).map(|_| ())
    }

    fn encode_pcapng<W: Write>(
        &self,
        links: &CaptureLinkTypes,
        open: impl FnOnce() -> Result<W, String>,
    ) -> Result<W, String> {
        let first = self.records.first().ok_or("Cannot export empty capture")?;
        let link_type = links.file_id(first.link_type)?;

        for record in &self.records {
            Self::validate(record)?;

            if links.file_id(record.link_type)? != link_type {
                return Err("Mixed link types not supported yet".into());
            }

            timestamp_micros(record)?;
        }

        let last_id = self.interface_ids.iter().copied().max().unwrap_or(0);
        if last_id as usize >= MAX_INTERFACES {
            return Err(format!(
                "PCAPNG collection export supports at most {MAX_INTERFACES} interfaces"
            ));
        }
        let mut writer = PcapNgWriter::new(open()?).map_err(|error| error.to_string())?;

        for _ in 0..=last_id {
            writer
                .add_interface(link_type, 65535)
                .map_err(|error| error.to_string())?;
        }

        for (index, record) in self.records.iter().enumerate() {
            writer
                .packet(
                    self.interface_ids.get(index).copied().unwrap_or(0),
                    timestamp_micros(record)?,
                    record.original_length,
                    &record.data,
                )
                .map_err(|error| error.to_string())?;
        }

        writer.finish().map_err(|error| error.to_string())
    }
}

fn timestamp_micros(record: &CaptureRecord) -> Result<u64, String> {
    u64::try_from(record.seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000))
        .and_then(|seconds| seconds.checked_add(record.microseconds as u64))
        .ok_or_else(|| "Capture timestamp overflow".into())
}
