use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::mpsc::{TrySendError, sync_channel},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    archive::{ArchivePolicy, CaptureArchive},
    metrics::{LiveMetrics, Metrics},
    reader::CaptureRecord,
};

#[derive(Debug, Clone)]
pub struct CapturePolicy {
    pub archive: ArchivePolicy,
    pub max_packets: Option<u64>,
    pub max_duration: Option<Duration>,
    pub snaplen: u32,
    pub buffer_bytes: u32,
    pub queue_capacity: usize,
}
impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            archive: ArchivePolicy::default(),
            max_packets: None,
            max_duration: None,
            snaplen: 262144,
            buffer_bytes: 16 * 1024 * 1024,
            queue_capacity: 64,
        }
    }
}
impl CapturePolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=262144).contains(&self.snaplen)
            || !(1..=64 * 1024 * 1024).contains(&self.buffer_bytes)
            || !(1..=256).contains(&self.queue_capacity)
            || self.max_packets == Some(0)
            || self.max_duration == Some(Duration::ZERO)
        {
            return Err("Invalid capture policy".into());
        }
        self.archive.validate()
    }
}

pub enum CaptureEvent {
    Record(CaptureRecord),
    Idle,
    End,
}
/// Backends must return promptly, including while idle, for cooperative cancellation.
pub trait CaptureSource: Send {
    fn link_type(&self) -> i32;
    fn poll(&mut self) -> Result<CaptureEvent, String>;
    fn dropped(&mut self) -> Option<u32> {
        None
    }
}

impl CaptureSource for pcap::Capture<pcap::Active> {
    fn link_type(&self) -> i32 {
        self.get_datalink().0
    }
    fn dropped(&mut self) -> Option<u32> {
        self.stats().ok().map(|s| s.dropped)
    }
    fn poll(&mut self) -> Result<CaptureEvent, String> {
        let link_type = self.link_type();
        match self.next_packet() {
            Ok(p) => Ok(CaptureEvent::Record(CaptureRecord {
                seconds: p.header.ts.tv_sec,
                microseconds: p.header.ts.tv_usec,
                original_length: p.header.len,
                captured_length: p.header.caplen,
                link_type,
                data: p.data.to_vec(),
            })),
            Err(pcap::Error::TimeoutExpired) => Ok(CaptureEvent::Idle),
            Err(e) => Err(e.to_string()),
        }
    }
}

const DISPLAY_LIMIT: usize = 512;

#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub interface: String,
    pub filter: String,
    pub output: PathBuf,
}

impl CaptureConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !crate::wireless::valid_name(&self.interface) {
            return Err("Invalid interface".into());
        }

        if self.filter.len() > 1024 || self.filter.contains(char::from(0)) {
            return Err("Invalid BPF filter".into());
        }

        if self.output.extension().and_then(|v| v.to_str()) != Some("pcapng") {
            return Err("Output must use .pcapng".into());
        }

        Ok(())
    }
}

pub fn interfaces() -> Result<Vec<String>, String> {
    let mut names = pcap::Device::list()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|device| device.name)
        .filter(|name| {
            name != "any"
                && !name.is_empty()
                && name.len() <= 15
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, 45 | 46 | 95))
        })
        .collect::<Vec<_>>();

    names.sort();
    names.dedup();

    Ok(names)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureState {
    Starting,
    Running,
    Stopping,
    Completed,
    Failed,
}

#[derive(Debug, Clone)]
pub struct RecordEntry {
    pub sequence: u64,
    pub record: Arc<CaptureRecord>,
}

#[derive(Debug, Clone)]
pub struct CaptureStatistics {
    pub state: CaptureState,
    pub packets: u64,
    pub saved_packets: u64,
    pub archive_bytes: u64,
    pub archive_files: u32,
    pub queue_stalls: u64,
    pub bytes: u64,
    pub truncated: u64,
    pub kernel_dropped: Option<u32>,
    pub elapsed: Duration,
    pub error: Option<String>,
}

struct Shared {
    state: CaptureState,
    records: VecDeque<RecordEntry>,
    metrics: Metrics,
    archive_bytes: u64,
    archive_files: u32,
    queue_stalls: u64,
    packets: u64,
    saved_packets: u64,
    bytes: u64,
    truncated: u64,
    kernel_dropped: Option<u32>,
    started: Instant,
    ended: Option<Instant>,
    error: Option<String>,
}

impl Shared {
    fn new() -> Self {
        Self {
            state: CaptureState::Starting,
            records: VecDeque::new(),
            metrics: Metrics::default(),
            archive_bytes: 0,
            archive_files: 0,
            queue_stalls: 0,
            packets: 0,
            saved_packets: 0,
            bytes: 0,
            truncated: 0,
            kernel_dropped: None,
            started: Instant::now(),
            ended: None,
            error: None,
        }
    }

    fn mark_running(&mut self) {
        if self.state == CaptureState::Starting {
            self.state = CaptureState::Running;
            self.started = Instant::now();
        }
    }

    fn received(&mut self, record: &CaptureRecord) {
        self.metrics.observe(self.started.elapsed(), record);
        self.packets = self.packets.saturating_add(1);

        self.bytes = self.bytes.saturating_add(record.data.len() as u64);

        if record.captured_length < record.original_length {
            self.truncated = self.truncated.saturating_add(1);
        }
    }

    fn saved(&mut self, record: CaptureRecord) {
        self.saved_packets = self.saved_packets.saturating_add(1);

        if self.records.len() >= DISPLAY_LIMIT {
            self.records.pop_front();
        }

        self.records.push_back(RecordEntry {
            sequence: self.saved_packets,
            record: Arc::new(record),
        });
    }

    fn statistics(&self) -> CaptureStatistics {
        CaptureStatistics {
            state: self.state,
            packets: self.packets,
            saved_packets: self.saved_packets,
            archive_bytes: self.archive_bytes,
            archive_files: self.archive_files,
            queue_stalls: self.queue_stalls,
            bytes: self.bytes,
            truncated: self.truncated,
            kernel_dropped: self.kernel_dropped,
            elapsed: self
                .ended
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(self.started),
            error: self.error.clone(),
        }
    }
}

#[derive(Clone, Copy)]
struct DeviceOptions {
    monitor: bool,
    read_timeout_ms: i32,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            monitor: false,
            read_timeout_ms: 10,
        }
    }
}

pub struct ContinuousCapture {
    config: CaptureConfig,
    shared: Arc<Mutex<Shared>>,
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ContinuousCapture {
    pub fn start(config: CaptureConfig) -> Result<Self, String> {
        Self::start_with(config, CapturePolicy::default())
    }
    pub fn start_with(config: CaptureConfig, policy: CapturePolicy) -> Result<Self, String> {
        Self::spawn(config, policy, None, DeviceOptions::default())
    }
    pub fn start_configured(
        config: CaptureConfig,
        policy: CapturePolicy,
        monitor: bool,
        read_timeout_ms: u64,
    ) -> Result<Self, String> {
        let read_timeout_ms = i32::try_from(read_timeout_ms)
            .ok()
            .filter(|v| *v > 0)
            .ok_or("Invalid read timeout")?;
        Self::spawn(
            config,
            policy,
            None,
            DeviceOptions {
                monitor,
                read_timeout_ms,
            },
        )
    }
    /// A custom source is already opened; its own filtering applies instead of libpcap BPF.
    pub fn from_source(
        config: CaptureConfig,
        policy: CapturePolicy,
        source: impl CaptureSource + 'static,
    ) -> Result<Self, String> {
        if !config.filter.is_empty() {
            return Err("Custom sources require an empty BPF filter".into());
        }
        Self::spawn(
            config,
            policy,
            Some(Box::new(source)),
            DeviceOptions::default(),
        )
    }
    fn spawn(
        config: CaptureConfig,
        policy: CapturePolicy,
        source: Option<Box<dyn CaptureSource>>,
        options: DeviceOptions,
    ) -> Result<Self, String> {
        config.validate()?;
        policy.validate()?;

        let shared = Arc::new(Mutex::new(Shared::new()));

        let cancel = Arc::new(AtomicBool::new(false));

        let worker_state = Arc::clone(&shared);
        let worker_cancel = Arc::clone(&cancel);
        let worker_config = config.clone();

        let worker = thread::Builder::new()
            .name("rscapy-capture".into())
            .spawn(move || {
                let result = capture_loop(
                    &worker_config,
                    &worker_state,
                    &worker_cancel,
                    policy,
                    source,
                    options,
                    #[cfg(test)]
                    || {},
                );

                if let Ok(mut state) = worker_state.lock() {
                    state.ended = Some(Instant::now());

                    match result {
                        Ok(()) => {
                            state.state = CaptureState::Completed;
                        }

                        Err(error) => {
                            state.state = CaptureState::Failed;
                            state.error = Some(error);
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            config,
            shared,
            cancel,
            worker: Some(worker),
        })
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);

        if let Ok(mut state) = self.shared.lock()
            && matches!(state.state, CaptureState::Running | CaptureState::Starting)
        {
            state.state = CaptureState::Stopping;
        }
    }

    pub fn statistics(&self) -> Result<CaptureStatistics, String> {
        self.shared
            .lock()
            .map(|state| state.statistics())
            .map_err(|_| "Capture state poisoned".into())
    }

    pub fn metrics(&self) -> Result<LiveMetrics, String> {
        let state = self.shared.lock().map_err(|_| "Capture state poisoned")?;
        Ok(state.metrics.snapshot(state.statistics().elapsed))
    }
    pub fn join(&mut self) -> Result<CaptureStatistics, String> {
        if let Some(worker) = self.worker.take() {
            self.finish_worker(worker)?;
        }
        let stats = self.statistics()?;
        if let Some(error) = stats.error.clone() {
            return Err(error);
        }
        Ok(stats)
    }
    pub fn recent(&self) -> Result<Vec<RecordEntry>, String> {
        self.shared
            .lock()
            .map(|state| state.records.iter().cloned().collect())
            .map_err(|_| "Capture state poisoned".into())
    }

    fn finish_worker(&self, worker: thread::JoinHandle<()>) -> Result<(), String> {
        if worker.join().is_err() {
            let mut state = self.shared.lock().map_err(|_| "Capture state poisoned")?;
            state.state = CaptureState::Failed;
            state.error = Some("Capture worker panicked".into());
            state.ended = Some(Instant::now());
            return Err("Capture worker panicked".into());
        }
        Ok(())
    }

    pub fn reap(&mut self) -> Result<bool, String> {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
            && let Some(worker) = self.worker.take()
        {
            self.finish_worker(worker)?;
        }

        Ok(self.worker.is_none())
    }
}

impl Drop for ContinuousCapture {
    fn drop(&mut self) {
        self.stop();

        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn capture_loop(
    config: &CaptureConfig,
    shared: &Mutex<Shared>,
    cancel: &AtomicBool,
    policy: CapturePolicy,
    source: Option<Box<dyn CaptureSource>>,
    options: DeviceOptions,
    #[cfg(test)] before_append: impl Fn() + Send,
) -> Result<(), String> {
    if cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut source: Box<dyn CaptureSource> = match source {
        Some(source) => {
            if options.monitor {
                crate::wireless::validate_link(source.link_type())?;
            }
            source
        }
        None => {
            if options.monitor {
                crate::wireless::require_monitor(&config.interface)?;
            }
            let mut handle = pcap::Capture::from_device(config.interface.as_str())
                .map_err(|e| e.to_string())?
                .promisc(false)
                .snaplen(policy.snaplen as i32)
                .buffer_size(policy.buffer_bytes as i32)
                .timeout(options.read_timeout_ms)
                .open()
                .map_err(|e| e.to_string())?
                .setnonblock()
                .map_err(|e| e.to_string())?;
            if options.monitor {
                crate::wireless::validate_link(handle.get_datalink().0)?;
                crate::wireless::require_monitor(&config.interface)?;
            }
            if !config.filter.is_empty() {
                handle
                    .filter(&config.filter, true)
                    .map_err(|e| format!("BPF error: {e}"))?;
            }
            Box::new(handle)
        }
    };
    if cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    let link = match source.link_type() {
        12 => 101,
        other => u16::try_from(other).map_err(|_| "Unsupported capture link type")?,
    };
    let mut archive = CaptureArchive::create(&config.output, link, policy.snaplen, policy.archive)?;
    let lock = || {
        shared
            .lock()
            .map_err(|_| "Capture state poisoned".to_string())
    };
    let started = {
        let mut state = lock()?;
        state.archive_bytes = archive.bytes();
        state.archive_files = archive.files();
        state.mark_running();
        state.started
    };
    let (tx, rx) = sync_channel::<CaptureRecord>(policy.queue_capacity);
    thread::scope(|scope| {
        let recorder = thread::Builder::new()
            .name("rscapy-recorder".into())
            .spawn_scoped(scope, move || {
                let result = rx.into_iter().try_for_each(|record| {
                    #[cfg(test)]
                    before_append();
                    archive.append(&record)?;
                    let mut state = lock()?;
                    state.archive_bytes = archive.bytes();
                    state.archive_files = archive.files();
                    state.saved(record);
                    Ok::<_, String>(())
                });
                archive.finish()?;
                result
            })
            .map_err(|e| e.to_string())?;
        let mut last_stats = started;
        let mut received = 0u64;
        let consumer = &recorder;
        let ingest = (|| -> Result<(), String> {
            while !cancel.load(Ordering::Acquire)
                && !policy.max_duration.is_some_and(|d| started.elapsed() >= d)
                && !policy.max_packets.is_some_and(|n| received >= n)
            {
                if consumer.is_finished() {
                    break;
                }
                if last_stats.elapsed() >= Duration::from_millis(500) {
                    let drops = source.dropped();
                    lock()?.kernel_dropped = drops;
                    last_stats = Instant::now();
                }
                match source.poll()? {
                    CaptureEvent::End => break,
                    CaptureEvent::Idle => thread::sleep(Duration::from_millis(2)),
                    CaptureEvent::Record(record) => {
                        if record.data.len() > policy.snaplen as usize {
                            return Err("Source exceeded snapshot length".into());
                        }
                        lock()?.received(&record);
                        received += 1;
                        match tx.try_send(record) {
                            Ok(()) => {}
                            Err(TrySendError::Disconnected(_)) => break,
                            Err(TrySendError::Full(record)) => {
                                let mut state = lock()?;
                                state.queue_stalls = state.queue_stalls.saturating_add(1);
                                drop(state);
                                if tx.send(record).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        })();
        drop(tx);
        let drops = source.dropped();
        lock()?.kernel_dropped = drops;
        recorder.join().map_err(|_| "Recorder panicked")??;
        ingest
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> CaptureRecord {
        CaptureRecord {
            seconds: 1,
            microseconds: 0,
            original_length: 100,
            captured_length: 3,
            link_type: 1,
            data: vec![0xff, 0, 1],
        }
    }

    #[test]
    fn wireless_archive_drains_on_cancel_and_rejects_wrong_monitor_link() {
        struct Synthetic(i32, Arc<AtomicBool>);
        impl CaptureSource for Synthetic {
            fn link_type(&self) -> i32 {
                self.0
            }
            fn poll(&mut self) -> Result<CaptureEvent, String> {
                self.1.store(true, Ordering::Release);
                Ok(CaptureEvent::Record(CaptureRecord {
                    link_type: self.0,
                    ..record()
                }))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        for link in [1, 105, 127] {
            let config = CaptureConfig {
                interface: "synthetic".into(),
                filter: String::new(),
                output: dir.path().join(format!("{link}.pcapng")),
            };
            let cancel = Arc::new(AtomicBool::new(false));
            let shared = Mutex::new(Shared::new());
            let result = capture_loop(
                &config,
                &shared,
                &cancel,
                CapturePolicy {
                    snaplen: 3,
                    ..Default::default()
                },
                Some(Box::new(Synthetic(link, cancel.clone()))),
                DeviceOptions {
                    monitor: true,
                    ..Default::default()
                },
                || {},
            );
            if link == 1 {
                assert!(result.is_err());
                assert!(!cancel.load(Ordering::Acquire));
                assert!(!config.output.exists());
                continue;
            }
            result.unwrap();
            assert_eq!(shared.lock().unwrap().saved_packets, 1);
            let mut reader = crate::archive::ArchiveReader::open(&config.output, 1).unwrap();
            let item = reader.read(0).unwrap();
            assert_eq!(
                (item.link_type, item.original_length, item.captured_length),
                (link, 100, 3)
            );
            assert_eq!(item.data, record().data);
        }
    }

    #[test]
    fn stalled_writer_drains_in_order_after_backpressure() {
        struct Burst(u8);
        impl CaptureSource for Burst {
            fn link_type(&self) -> i32 {
                1
            }
            fn poll(&mut self) -> Result<CaptureEvent, String> {
                self.0 += 1;
                let mut item = record();
                item.data[2] = self.0;
                Ok(CaptureEvent::Record(item))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let config = CaptureConfig {
            interface: "synthetic".into(),
            filter: String::new(),
            output: dir.path().join("slow.pcapng"),
        };
        let shared = Mutex::new(Shared::new());
        let policy = CapturePolicy {
            queue_capacity: 1,
            max_packets: Some(64),
            ..Default::default()
        };
        // Hold the first append until the producer is blocked behind the queued second record.
        capture_loop(
            &config,
            &shared,
            &AtomicBool::new(false),
            policy,
            Some(Box::new(Burst(0))),
            DeviceOptions::default(),
            || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while {
                    let state = shared.lock().unwrap();
                    state.packets < 3 || state.queue_stalls == 0
                } {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(1));
                }
            },
        )
        .unwrap();
        let stats = shared.lock().unwrap().statistics();
        assert!(stats.queue_stalls > 0);
        assert_eq!((stats.packets, stats.saved_packets), (64, 64));
        let mut history = crate::archive::ArchiveReader::open(&config.output, 1).unwrap();
        for i in 0..64 {
            assert_eq!(history.read(i).unwrap().data[2], (i + 1) as u8);
        }
    }

    #[test]
    fn startup_does_not_override_stop() {
        let mut state = Shared::new();
        state.state = CaptureState::Stopping;
        state.mark_running();
        assert_eq!(state.state, CaptureState::Stopping);
    }

    #[test]
    fn display_limit_does_not_limit_saved_packets() {
        let mut state = Shared::new();

        for _ in 0..1000 {
            let item = record();

            state.received(&item);
            state.saved(item);
        }

        assert_eq!(state.packets, 1000);
        assert_eq!(state.saved_packets, 1000);
        assert_eq!(state.truncated, 1000);
        assert_eq!(state.records.len(), DISPLAY_LIMIT);
    }

    #[test]
    fn received_and_saved_counts_are_distinct() {
        let mut state = Shared::new();

        state.received(&record());

        assert_eq!(state.packets, 1);
        assert_eq!(state.saved_packets, 0);
    }

    #[test]
    fn invalid_interface_is_rejected() {
        let config = CaptureConfig {
            interface: "any".into(),
            filter: String::new(),
            output: PathBuf::from("capture.pcapng"),
        };

        assert!(config.validate().is_err());
    }
}
