use std::{fs::OpenOptions, io::Write, path::Path};

use crate::{
    ngwriter::PcapNgWriter,
    reader::{CaptureRecord, read_capture},
};

pub const MAX_RECORDS: usize = 32;

pub const MAX_CAPTURE_BYTES: usize = MAX_RECORDS * 65535;

#[derive(Debug, Clone, Default)]
pub struct CaptureCollection {
    records: Vec<CaptureRecord>,
    bytes: usize,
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

    pub fn read(path: &Path) -> Result<Self, String> {
        let metadata = std::fs::metadata(path).map_err(|error| error.to_string())?;

        if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
            return Err("Expected a regular capture file up to 64 MiB".into());
        }

        let records = read_capture(path, MAX_RECORDS + 1, MAX_CAPTURE_BYTES + 65535)?;

        let mut collection = Self::default();

        for record in records {
            collection.push(record)?;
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
        let first = self.records.first().ok_or("Cannot export empty capture")?;

        let link_type = file_link_type(first.link_type)?;

        for record in &self.records {
            Self::validate(record)?;

            if file_link_type(record.link_type)? != link_type
                || record.seconds > i64::from(u32::MAX)
            {
                return Err("PCAP requires a single link type and 32-bit timestamp".into());
            }
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| error.to_string())?;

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

            file.sync_all()
        })();

        drop(file);

        result.map_err(|error| format!("PCAP write failed; partial output may exist: {error}"))
    }

    pub fn write_pcapng(&self, path: &Path) -> Result<(), String> {
        let first = self.records.first().ok_or("Cannot export empty capture")?;

        let link_type = file_link_type(first.link_type)?;

        for record in &self.records {
            Self::validate(record)?;

            if file_link_type(record.link_type)? != link_type {
                return Err("Mixed link types not supported yet".into());
            }

            timestamp_micros(record)?;
        }

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| error.to_string())?;

        let mut writer = PcapNgWriter::new(file).map_err(|error| error.to_string())?;

        let interface = writer
            .add_interface(link_type, 65535)
            .map_err(|error| error.to_string())?;

        for record in &self.records {
            writer
                .packet(
                    interface,
                    timestamp_micros(record)?,
                    record.original_length,
                    &record.data,
                )
                .map_err(|error| error.to_string())?;
        }

        let file = writer.finish().map_err(|error| error.to_string())?;

        file.sync_all().map_err(|error| error.to_string())
    }
}

fn timestamp_micros(record: &CaptureRecord) -> Result<u64, String> {
    u64::try_from(record.seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000))
        .and_then(|seconds| seconds.checked_add(record.microseconds as u64))
        .ok_or_else(|| "Capture timestamp overflow".into())
}

fn file_link_type(link_type: i32) -> Result<u16, String> {
    // Linux DLT_RAW is 12.
    // PCAP LINKTYPE_RAW is 101.

    match link_type {
        1 => Ok(1),
        12 | 101 => Ok(101),
        228 => Ok(228),
        229 => Ok(229),
        _ => Err("Unsupported export link type".into()),
    }
}
