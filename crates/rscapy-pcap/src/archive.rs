//! Single-interface PCAPNG archives. Use a trusted parent directory; on
//! non-Unix systems its inherited ACL must restrict access to the owner.
//! Segment one uses the requested path, then `name.000002.pcapng`, etc.

use crate::{ngwriter::PcapNgWriter, reader::CaptureRecord};
use std::{
    fs::{File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

// PcapNgWriter emits a 28-byte SHB, 20-byte IDB and optionless EPBs.
const HEADER: u64 = 48;
const MAX_CAPTURE: u32 = 16 * 1024 * 1024;

fn packet_bytes(captured: u32) -> u64 {
    32 + u64::from(captured).next_multiple_of(4)
}

/// Byte limits include all PCAPNG headers, trailers and padding. No limits by default.
#[derive(Clone, Debug, Default)]
pub struct ArchivePolicy {
    pub max_bytes: Option<u64>,
    /// Hard per-file limit. A packet must fit in an otherwise empty file.
    pub rotate_bytes: Option<u64>,
    pub rotate_packets: Option<u64>,
    /// Monotonic time since file creation, checked on append; empty files never rotate.
    pub rotate_after: Option<Duration>,
    pub max_files: Option<u32>,
}

impl ArchivePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_bytes.is_some_and(|n| n < HEADER) {
            return Err("Archive byte quota cannot fit PCAPNG headers".into());
        }
        if self
            .rotate_bytes
            .is_some_and(|n| n < HEADER + packet_bytes(0))
        {
            return Err("Rotation size cannot fit a PCAPNG packet block".into());
        }
        if self.rotate_packets == Some(0)
            || self.rotate_after == Some(Duration::ZERO)
            || self.max_files == Some(0)
        {
            return Err("Archive limits must be positive".into());
        }
        Ok(())
    }
}

fn segment(base: &Path, number: u32) -> PathBuf {
    if number == 1 {
        return base.to_owned();
    }
    let mut name = base.file_stem().unwrap_or_default().to_owned();
    name.push(format!(".{number:06}.pcapng"));
    base.with_file_name(name)
}

fn storage(error: io::Error) -> String {
    format!("Capture storage failed: {error}")
}

fn start_file(path: &Path, link: u16, snaplen: u32) -> Result<PcapNgWriter<File>, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
    let mut writer = PcapNgWriter::new(file).map_err(storage)?;
    writer.add_interface(link, snaplen).map_err(storage)?;
    Ok(writer)
}

pub struct CaptureArchive {
    base: PathBuf,
    policy: ArchivePolicy,
    link: u16,
    snaplen: u32,
    writer: Option<PcapNgWriter<File>>,
    started: Instant,
    packets: u64,
    current: u64,
    bytes: u64,
    files: u32,
    stopped: bool,
}

impl CaptureArchive {
    pub fn create(
        path: &Path,
        link: u16,
        snaplen: u32,
        policy: ArchivePolicy,
    ) -> Result<Self, String> {
        policy.validate()?;
        if snaplen == 0 {
            return Err("Invalid snaplen".into());
        }
        let base = std::path::absolute(path).map_err(storage)?;
        let writer = start_file(&base, link, snaplen)?;
        Ok(Self {
            base,
            policy,
            link,
            snaplen,
            writer: Some(writer),
            started: Instant::now(),
            packets: 0,
            current: HEADER,
            bytes: HEADER,
            files: 1,
            stopped: false,
        })
    }

    /// Bytes in successfully written headers and complete packet blocks.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn files(&self) -> u32 {
        self.files
    }

    fn close_file(&mut self) -> Result<(), String> {
        if let Some(writer) = self.writer.take() {
            writer
                .finish()
                .and_then(|file| file.sync_all())
                .map_err(storage)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<(), String> {
        self.close_file()
    }

    /// Invalid records are rejected before rotation. Quota and storage errors
    /// are terminal: never append behind a potentially incomplete block.
    pub fn append(&mut self, record: &CaptureRecord) -> Result<(), String> {
        if self.stopped {
            return Err("Capture archive stopped".into());
        }
        let captured = record.captured_length;
        if captured as usize != record.data.len()
            || captured > self.snaplen.min(MAX_CAPTURE)
            || captured > record.original_length
        {
            return Err("Invalid captured packet length".into());
        }
        if record.link_type != i32::from(self.link) && !(self.link == 101 && record.link_type == 12)
        {
            return Err("Capture link type mismatch".into());
        }
        if !(0..1_000_000).contains(&record.microseconds) {
            return Err("Invalid capture timestamp".into());
        }
        let timestamp = u64::try_from(record.seconds)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000))
            .and_then(|s| s.checked_add(record.microseconds as u64))
            .ok_or("Invalid capture timestamp")?;
        let size = packet_bytes(captured);
        if self.policy.rotate_bytes.is_some_and(|n| HEADER + size > n) {
            return Err("Packet exceeds archive rotation size".into());
        }
        let rotate = self.packets != 0
            && (self
                .policy
                .rotate_packets
                .is_some_and(|n| self.packets >= n)
                || self
                    .policy
                    .rotate_bytes
                    .is_some_and(|n| self.current > n - size)
                || self
                    .policy
                    .rotate_after
                    .is_some_and(|d| self.started.elapsed() >= d));

        self.stopped = true;
        let total = self
            .bytes
            .checked_add(size + if rotate { HEADER } else { 0 })
            .ok_or("Archive size overflow")?;
        if self.policy.max_bytes.is_some_and(|n| total > n) {
            return Err("Archive byte quota reached".into());
        }
        if rotate {
            if self.files >= self.policy.max_files.unwrap_or(u32::MAX) {
                return Err("Archive file quota reached".into());
            }
            self.close_file()?;
            let path = segment(&self.base, self.files + 1);
            self.writer = Some(start_file(&path, self.link, self.snaplen)?);
            self.files += 1;
            self.bytes += HEADER;
            self.current = HEADER;
            self.packets = 0;
            self.started = Instant::now();
        }
        self.writer
            .as_mut()
            .ok_or("Archive closed")?
            .packet(0, timestamp, record.original_length, &record.data)
            .map_err(storage)?;
        self.bytes = total;
        self.current += size;
        self.packets += 1;
        self.stopped = false;
        Ok(())
    }
}

/// Read-only snapshot for this writer's PCAPNG layout. The anonymous temporary
/// index costs 12 disk bytes per packet, not counted against capture quotas.
/// Keep the input files unchanged during use. Validation is structural: PCAPNG
/// block lengths cannot detect payload bit flips or loss of whole trailing blocks.
pub struct ArchiveReader {
    base: PathBuf,
    index: File,
    records: u64,
    ignored: u64,
    link: u16,
    snaplen: u32,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid archive PCAPNG block")
}

fn open_segment(path: &Path) -> io::Result<BufReader<File>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(BufReader::new(File::open(path)?))
}

fn canonical_header(link: u16, snaplen: u32) -> io::Result<Vec<u8>> {
    let mut expected = PcapNgWriter::new(Vec::new())?;
    expected.add_interface(link, snaplen)?;
    expected.finish()
}

fn header(input: &mut impl Read) -> io::Result<(u16, u32)> {
    let mut bytes = [0; HEADER as usize];
    input.read_exact(&mut bytes)?;
    let link = u16::from_le_bytes([bytes[36], bytes[37]]);
    let snaplen = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    // Compare the entire canonical header, including both length pairs.
    if canonical_header(link, snaplen)? != bytes {
        return Err(invalid());
    }
    Ok((link, snaplen))
}

// Check even a partial prefix before treating EOF as a torn write.
fn expect_bytes(input: &mut BufReader<File>, expected: &[u8]) -> io::Result<()> {
    for &byte in expected {
        let mut actual = [0];
        input.read_exact(&mut actual)?;
        if actual[0] != byte {
            return Err(invalid());
        }
    }
    Ok(())
}

fn word(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// A short read is recoverable only at the physical end of the last segment.
/// Check the declared sizes before allocating or skipping any packet data.
fn packet(
    input: &mut BufReader<File>,
    link: u16,
    snaplen: u32,
    load: bool,
) -> io::Result<CaptureRecord> {
    expect_bytes(input, &6u32.to_le_bytes())?;
    let size = word(input)?;
    if !size.is_multiple_of(4)
        || !(32..=packet_bytes(snaplen.min(MAX_CAPTURE))).contains(&u64::from(size))
    {
        return Err(invalid());
    }
    expect_bytes(input, &[0; 4])?;
    let high = word(input)?;
    let low = word(input)?;
    let captured = word(input)?;
    if captured > snaplen.min(MAX_CAPTURE) || packet_bytes(captured) != u64::from(size) {
        return Err(invalid());
    }
    let original = word(input)?;
    if captured > original {
        return Err(invalid());
    }
    let mut data = Vec::new();
    if load {
        data.resize(captured as usize, 0);
        input.read_exact(&mut data)?;
    } else {
        input.seek_relative(i64::from(captured))?;
    }
    let padding = (size - 32 - captured) as usize;
    expect_bytes(input, &[0; 3][..padding])?;
    expect_bytes(input, &size.to_le_bytes())?;
    let timestamp = (u64::from(high) << 32) | u64::from(low);
    Ok(CaptureRecord {
        seconds: (timestamp / 1_000_000) as i64,
        microseconds: (timestamp % 1_000_000) as i64,
        link_type: link.into(),
        captured_length: captured,
        original_length: original,
        data,
    })
}

impl ArchiveReader {
    /// Validate exactly `files` segments (including the base file) and index them.
    pub fn open(path: &Path, files: u32) -> Result<Self, String> {
        Self::scan(path, files, false, None, || false).map_err(storage)
    }

    /// As `open`, but ignore a torn final packet or a partially written
    /// header of a rotated file matching the first segment's configuration.
    /// Never truncate, rewrite or skip past a malformed complete block.
    pub fn recover(path: &Path, files: u32) -> Result<Self, String> {
        Self::scan(path, files, true, None, || false).map_err(storage)
    }

    /// Index only the completed prefix reported by one capture statistics snapshot.
    /// Later appends and rotation are allowed, but existing blocks must not change.
    pub fn snapshot(
        path: &Path,
        files: u32,
        saved: u64,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self, String> {
        if saved == 0 {
            return Err("No saved packets yet".into());
        }
        Self::scan(path, files, false, Some(saved), cancelled).map_err(storage)
    }

    fn scan(
        path: &Path,
        files: u32,
        recover: bool,
        limit: Option<u64>,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<Self> {
        if files == 0 {
            return Err(invalid());
        }
        let base = std::path::absolute(path)?;
        let mut index = BufWriter::new(tempfile::tempfile()?);
        let mut interface = None;
        let mut records = 0u64;
        let mut ignored = 0;
        for number in 1..=files {
            if cancelled() {
                return Err(io::Error::other("Archive indexing cancelled"));
            }
            let mut input = open_segment(&segment(&base, number))?;
            let end = input.get_ref().metadata()?.len();
            if recover
                && number == files
                && end < HEADER
                && let Some((link, snaplen)) = interface
            {
                let expected = canonical_header(link, snaplen)?;
                expect_bytes(&mut input, &expected[..end as usize])?;
                ignored = end;
                break;
            }
            let (link, snaplen) = header(&mut input)?;
            if interface
                .replace((link, snaplen))
                .is_some_and(|old| old != (link, snaplen))
            {
                return Err(invalid());
            }
            let mut offset = HEADER;
            while offset < end && limit != Some(records) {
                if cancelled() {
                    return Err(io::Error::other("Archive indexing cancelled"));
                }
                let record = match packet(&mut input, link, snaplen, false) {
                    Ok(record) => record,
                    Err(e)
                        if recover
                            && number == files
                            && e.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        ignored = end - offset;
                        break;
                    }
                    Err(e) => return Err(e),
                };
                index.write_all(&number.to_le_bytes())?;
                index.write_all(&offset.to_le_bytes())?;
                records = records.checked_add(1).ok_or_else(invalid)?;
                offset = offset
                    .checked_add(packet_bytes(record.captured_length))
                    .ok_or_else(invalid)?;
            }
        }
        if limit.is_some_and(|n| records != n) {
            return Err(io::Error::other("Archive shorter than saved count"));
        }
        let (link, snaplen) = interface.ok_or_else(invalid)?;
        Ok(Self {
            base,
            index: index.into_inner().map_err(|e| e.into_error())?,
            records,
            ignored,
            link,
            snaplen,
        })
    }

    pub fn len(&self) -> u64 {
        self.records
    }
    pub fn is_empty(&self) -> bool {
        self.records == 0
    }
    pub fn ignored_bytes(&self) -> u64 {
        self.ignored
    }

    /// Zero-based packet number across all segments, in append order.
    pub fn read(&mut self, index: u64) -> Result<CaptureRecord, String> {
        if index >= self.records {
            return Err("Archive record index out of range".into());
        }
        let position = index.checked_mul(12).ok_or("Archive index overflow")?;
        self.index
            .seek(SeekFrom::Start(position))
            .map_err(storage)?;
        let mut number = [0; 4];
        let mut offset = [0; 8];
        self.index.read_exact(&mut number).map_err(storage)?;
        self.index.read_exact(&mut offset).map_err(storage)?;
        let mut input =
            open_segment(&segment(&self.base, u32::from_le_bytes(number))).map_err(storage)?;
        if header(&mut input).map_err(storage)? != (self.link, self.snaplen) {
            return Err("Archive interface changed".into());
        }
        input
            .seek(SeekFrom::Start(u64::from_le_bytes(offset)))
            .map_err(storage)?;
        packet(&mut input, self.link, self.snaplen, true).map_err(storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn record(byte: u8) -> CaptureRecord {
        CaptureRecord {
            seconds: 1_700_000_000,
            microseconds: 999_999,
            original_length: 99,
            captured_length: 3,
            link_type: 1,
            data: vec![byte; 3],
        }
    }

    fn per_packet() -> ArchivePolicy {
        ArchivePolicy {
            rotate_packets: Some(1),
            ..Default::default()
        }
    }

    #[test]
    fn byte_rotation_and_random_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.pcapng");
        let policy = ArchivePolicy {
            rotate_bytes: Some(120),
            max_bytes: Some(204),
            ..Default::default()
        };
        let mut archive = CaptureArchive::create(&path, 1, 64, policy).unwrap();
        for n in 0..3 {
            archive.append(&record(n)).unwrap();
        }
        assert_eq!((archive.bytes(), archive.files()), (204, 2));
        assert!(archive.append(&record(3)).is_err());
        archive.finish().unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 120);
        assert_eq!(
            fs::metadata(dir.path().join("test.000002.pcapng"))
                .unwrap()
                .len(),
            84
        );
        let mut reader = ArchiveReader::open(&path, 2).unwrap();
        assert_eq!(reader.len(), 3);
        for n in [2, 0, 1] {
            let item = reader.read(n).unwrap();
            assert_eq!(item.data, vec![n as u8; 3]);
            assert_eq!(
                (item.captured_length, item.original_length, item.link_type),
                (3, 99, 1)
            );
            assert_eq!((item.seconds, item.microseconds), (1_700_000_000, 999_999));
        }
        assert!(reader.read(3).is_err());
    }

    #[test]
    fn rotation_preflights_both_quotas() {
        for policy in [
            ArchivePolicy {
                max_files: Some(2),
                ..per_packet()
            },
            ArchivePolicy {
                max_bytes: Some(251),
                ..per_packet()
            },
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("capture.pcapng");
            let mut archive = CaptureArchive::create(&path, 1, 64, policy).unwrap();
            archive.append(&record(1)).unwrap();
            archive.append(&record(2)).unwrap();
            assert!(archive.append(&record(3)).unwrap_err().contains("quota"));
            assert!(archive.append(&record(4)).is_err());
            assert_eq!((archive.bytes(), archive.files()), (168, 2));
            archive.finish().unwrap();
            assert!(!segment(&path, 3).exists());
            assert_eq!(ArchiveReader::open(&path, 2).unwrap().len(), 2);
        }
    }

    #[test]
    fn elapsed_rotation_never_creates_empty_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("time.pcapng");
        let policy = ArchivePolicy {
            rotate_after: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let mut archive = CaptureArchive::create(&path, 101, 64, policy).unwrap();
        let mut item = record(0);
        item.link_type = 12;
        for count in 1..=2 {
            archive.started -= Duration::from_secs(61);
            archive.append(&item).unwrap();
            assert_eq!(archive.files(), count);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(segment(&path, count))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o077,
                    0
                );
            }
        }
        archive.finish().unwrap();
        assert_eq!(
            ArchiveReader::open(&path, 2)
                .unwrap()
                .read(1)
                .unwrap()
                .link_type,
            101
        );
    }

    #[test]
    fn collisions_never_clobber_or_skip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("collision.pcapng");
        let mut archive = CaptureArchive::create(&path, 1, 64, per_packet()).unwrap();
        archive.append(&record(0)).unwrap();
        assert!(CaptureArchive::create(&path, 1, 64, per_packet()).is_err());
        let next = segment(&path, 2);
        fs::write(&next, b"existing").unwrap();
        assert!(archive.append(&record(1)).is_err());
        archive.finish().unwrap();
        assert_eq!(fs::read(next).unwrap(), b"existing");
        assert_eq!(ArchiveReader::open(&path, 1).unwrap().len(), 1);
        assert!(!segment(&path, 3).exists());
    }

    #[test]
    fn invalid_inputs_have_no_storage_side_effects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.pcapng");
        for policy in [
            ArchivePolicy {
                max_bytes: Some(47),
                ..Default::default()
            },
            ArchivePolicy {
                rotate_packets: Some(0),
                ..Default::default()
            },
            ArchivePolicy {
                rotate_bytes: Some(79),
                ..Default::default()
            },
            ArchivePolicy {
                rotate_after: Some(Duration::ZERO),
                ..Default::default()
            },
            ArchivePolicy {
                max_files: Some(0),
                ..Default::default()
            },
        ] {
            assert!(CaptureArchive::create(&path, 1, 64, policy).is_err());
        }
        assert!(CaptureArchive::create(&path, 1, 0, per_packet()).is_err());
        assert!(!path.exists());
        let mut archive = CaptureArchive::create(&path, 1, 64, per_packet()).unwrap();
        archive.append(&record(0)).unwrap();
        for item in [
            CaptureRecord {
                captured_length: 2,
                ..record(0)
            },
            CaptureRecord {
                original_length: 2,
                ..record(0)
            },
            CaptureRecord {
                seconds: i64::MAX,
                ..record(0)
            },
            CaptureRecord {
                microseconds: -1,
                ..record(0)
            },
            CaptureRecord {
                link_type: 2,
                ..record(0)
            },
        ] {
            assert!(archive.append(&item).is_err());
        }
        assert_eq!((archive.bytes(), archive.files()), (84, 1));
        assert!(!segment(&path, 2).exists());
    }

    #[test]
    fn recover_torn_rotation_only_for_matching_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rotate.pcapng");
        let mut archive = CaptureArchive::create(&path, 1, 64, per_packet()).unwrap();
        archive.append(&record(1)).unwrap();
        archive.finish().unwrap();
        let next = segment(&path, 2);
        let bytes = fs::read(&path).unwrap();
        fs::write(&next, &bytes[..39]).unwrap();
        assert!(ArchiveReader::open(&path, 2).is_err());
        let mut reader = ArchiveReader::recover(&path, 2).unwrap();
        assert_eq!(reader.ignored_bytes(), 39);
        assert_eq!(reader.read(0).unwrap().data, vec![1; 3]);
        fs::write(&next, b"unrelated").unwrap();
        assert!(ArchiveReader::recover(&path, 2).is_err());
    }

    #[test]
    fn recover_only_complete_packets_in_final_segment() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recover.pcapng");
        let mut archive = CaptureArchive::create(&path, 1, 64, ArchivePolicy::default()).unwrap();
        archive.append(&record(1)).unwrap();
        archive.append(&record(2)).unwrap();
        archive.finish().unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::write(segment(&path, 2), &bytes).unwrap();
        for end in 85..bytes.len() {
            fs::write(&path, &bytes[..end]).unwrap();
            assert!(ArchiveReader::open(&path, 1).is_err());
            assert!(ArchiveReader::recover(&path, 2).is_err());
            let mut reader = ArchiveReader::recover(&path, 1).unwrap();
            assert_eq!(reader.ignored_bytes(), (end - 84) as u64);
            assert_eq!(reader.len(), 1);
            assert_eq!(reader.read(0).unwrap().data, vec![1; 3]);
            assert_eq!(fs::read(&path).unwrap(), bytes[..end]);
        }
        for offset in [0, 24, 28, 44, 84, 88, 92, 104, 115, 116] {
            let mut corrupt = bytes.clone();
            corrupt[offset] ^= 0xff;
            fs::write(&path, corrupt).unwrap();
            assert!(ArchiveReader::recover(&path, 1).is_err(), "byte {offset}");
        }
    }
}
