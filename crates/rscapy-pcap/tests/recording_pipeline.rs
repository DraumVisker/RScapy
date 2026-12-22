use rscapy_pcap::{
    archive::ArchiveReader,
    continuous::{
        CaptureConfig, CaptureEvent, CapturePolicy, CaptureSource, CaptureState, ContinuousCapture,
    },
    reader::CaptureRecord,
};
use std::time::Duration;

struct Synthetic(u32);
impl CaptureSource for Synthetic {
    fn link_type(&self) -> i32 {
        1
    }
    fn poll(&mut self) -> Result<CaptureEvent, String> {
        self.0 += 1;
        Ok(CaptureEvent::Record(CaptureRecord {
            seconds: 1,
            microseconds: self.0.into(),
            original_length: 100,
            captured_length: 3,
            link_type: 1,
            data: vec![0xff, 0, self.0 as u8],
        }))
    }
    fn dropped(&mut self) -> Option<u32> {
        Some(7)
    }
}
fn config(dir: &tempfile::TempDir) -> CaptureConfig {
    CaptureConfig {
        interface: "synthetic".into(),
        filter: String::new(),
        output: dir.path().join("test.pcapng"),
    }
}
#[test]
fn bounded_recording_pressure_and_restart() {
    struct Session {
        source: Synthetic,
        idle_after: u32,
    }
    impl CaptureSource for Session {
        fn link_type(&self) -> i32 {
            self.source.link_type()
        }
        fn poll(&mut self) -> Result<CaptureEvent, String> {
            if self.source.0 >= self.idle_after {
                return Ok(CaptureEvent::Idle);
            }
            self.source.poll()
        }
        fn dropped(&mut self) -> Option<u32> {
            self.source.dropped()
        }
    }
    for cycle in 0..16 {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(&dir);
        let mut policy = CapturePolicy {
            max_packets: Some(4096),
            max_duration: Some(Duration::from_secs(10)),
            queue_capacity: 1,
            ..Default::default()
        };
        policy.archive.rotate_packets = Some(256);
        let idle_after = if cycle % 2 == 1 { 32 } else { 4096 };
        let source = Session {
            source: Synthetic(0),
            idle_after,
        };
        let mut worker = ContinuousCapture::from_source(cfg.clone(), policy, source).unwrap();
        if cycle % 2 == 1 {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while worker.statistics().unwrap().saved_packets < 32 {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            worker.stop();
        }
        let stats = worker.join().unwrap();
        assert_eq!(stats.state, CaptureState::Completed);
        assert_eq!(stats.packets, stats.saved_packets);
        assert_eq!(stats.kernel_dropped, Some(7));
        assert_eq!(stats.saved_packets, u64::from(idle_after));
        assert_eq!(
            stats.archive_bytes,
            48 * u64::from(stats.archive_files) + 36 * stats.saved_packets
        );
        let history = ArchiveReader::open(&cfg.output, stats.archive_files).unwrap();
        assert_eq!(history.len(), stats.saved_packets);
        println!(
            "cycle={cycle} saved={} bytes={} stalls={} elapsed_us={}",
            stats.saved_packets,
            stats.archive_bytes,
            stats.queue_stalls,
            stats.elapsed.as_micros()
        );
    }
}

#[test]
fn malformed_payload_does_not_need_decoder() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let mut policy = CapturePolicy {
        max_packets: Some(1025),
        queue_capacity: 1,
        ..Default::default()
    };
    policy.archive.rotate_packets = Some(512);
    let mut worker = ContinuousCapture::from_source(cfg.clone(), policy, Synthetic(0)).unwrap();
    let stats = worker.join().unwrap();
    assert_eq!(stats.state, CaptureState::Completed);
    assert_eq!(
        (
            stats.packets,
            stats.saved_packets,
            stats.truncated,
            stats.archive_files
        ),
        (1025, 1025, 1025, 3)
    );
    assert_eq!(stats.kernel_dropped, Some(7));
    assert_eq!(stats.archive_bytes, 48 * 3 + 1025 * 36);
    let metrics = worker.metrics().unwrap();
    assert_eq!((metrics.packets, metrics.bytes), (1025, 3075));
    let rows = worker.recent().unwrap();
    assert_eq!(rows.len(), 512);
    assert_eq!(rows[0].sequence, 514);
    let mut history = ArchiveReader::open(&cfg.output, 3).unwrap();
    assert_eq!(history.len(), 1025);
    for i in [0, 511, 512, 1024] {
        let r = history.read(i).unwrap();
        assert_eq!(r.data, [255, 0, (i + 1) as u8]);
        assert_eq!(r.original_length, 100);
    }
}
#[test]
fn truncated_record_is_preserved_on_quota_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let mut policy = CapturePolicy {
        max_packets: Some(200),
        ..Default::default()
    };
    policy.archive.max_bytes = Some(84);
    let mut worker = ContinuousCapture::from_source(cfg.clone(), policy, Synthetic(0)).unwrap();
    assert!(worker.join().unwrap_err().contains("quota"));
    let stats = worker.statistics().unwrap();
    assert_eq!(stats.state, CaptureState::Failed);
    assert_eq!(stats.saved_packets, 1);
    assert_eq!(
        ArchiveReader::open(&cfg.output, 1)
            .unwrap()
            .read(0)
            .unwrap()
            .data,
        [255, 0, 1]
    );
}
#[test]
fn capture_length_mutations_reject_before_writing() {
    use rscapy_pcap::archive::CaptureArchive;
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let mut archive = CaptureArchive::create(&cfg.output, 1, 64, Default::default()).unwrap();
    let lengths = [0, 1, 2, 3, 4, 63, 64, 65, u32::MAX];
    for captured_length in lengths {
        for original_length in lengths {
            for size in [1, 3, 64, 65] {
                let record = CaptureRecord {
                    seconds: 1,
                    microseconds: 0,
                    link_type: 1,
                    captured_length,
                    original_length,
                    data: vec![0; size],
                };
                let before = archive.bytes();
                let valid = captured_length as usize == size
                    && size <= 64
                    && captured_length <= original_length;
                assert_eq!(archive.append(&record).is_ok(), valid);
                if !valid {
                    assert_eq!(archive.bytes(), before);
                }
            }
        }
    }
    archive.finish().unwrap();
}

#[test]
fn invalid_metadata_is_not_silently_normalized() {
    let dir = tempfile::tempdir().unwrap();
    let mut worker =
        ContinuousCapture::from_source(config(&dir), CapturePolicy::default(), Synthetic(999999))
            .unwrap();
    assert!(worker.join().unwrap_err().contains("timestamp"));
    assert_eq!(worker.statistics().unwrap().saved_packets, 0);
}
#[test]
fn invalid_policy_does_not_create_archive() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let policy = CapturePolicy {
        max_duration: Some(Duration::ZERO),
        ..Default::default()
    };
    assert!(ContinuousCapture::from_source(cfg.clone(), policy, Synthetic(0)).is_err());
    assert!(!cfg.output.exists());
}

struct FaultySource {
    remaining: u32,
    panic: bool,
}
impl CaptureSource for FaultySource {
    fn link_type(&self) -> i32 {
        1
    }
    fn poll(&mut self) -> Result<CaptureEvent, String> {
        if self.remaining > 0 {
            self.remaining -= 1;
            return Synthetic(self.remaining).poll();
        }
        assert!(!self.panic, "synthetic backend panic");
        Err("synthetic read error".into())
    }
    fn dropped(&mut self) -> Option<u32> {
        Some(12)
    }
}

#[test]
fn read_error_drains_queue_and_preserves_final_drops() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let mut worker = ContinuousCapture::from_source(
        cfg.clone(),
        CapturePolicy::default(),
        FaultySource {
            remaining: 64,
            panic: false,
        },
    )
    .unwrap();
    assert!(worker.join().unwrap_err().contains("synthetic read error"));
    let stats = worker.statistics().unwrap();
    assert_eq!(stats.kernel_dropped, Some(12));
    assert_eq!(stats.saved_packets, 64);
    assert_eq!(ArchiveReader::open(&cfg.output, 1).unwrap().len(), 64);
}
#[test]
fn joining_a_panicked_source_records_a_terminal_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut worker = ContinuousCapture::from_source(
        config(&dir),
        CapturePolicy::default(),
        FaultySource {
            remaining: 0,
            panic: true,
        },
    )
    .unwrap();
    for _ in 0..2 {
        assert!(worker.join().unwrap_err().contains("panicked"));
        assert_eq!(worker.statistics().unwrap().state, CaptureState::Failed);
    }
}
