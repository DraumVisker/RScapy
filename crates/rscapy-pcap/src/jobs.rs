use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    collection::CaptureCollection,
    live::{self, LiveCaptureResult},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureJobStatus {
    Running,
    Cancelling,
    Completed,
    Failed,
    Collected,
}

pub struct CaptureJob {
    cancel: Arc<AtomicBool>,
    receiver: Receiver<Result<LiveCaptureResult, String>>,
    worker: Option<JoinHandle<()>>,
    result: Option<Result<LiveCaptureResult, String>>,
    collected: bool,
}

impl CaptureJob {
    pub fn spawn(
        interface: String,
        filter: String,
        count: usize,
        timeout_ms: u64,
    ) -> Result<Self, String> {
        Self::spawn_configured(interface, filter, count, timeout_ms, 65535, false)
    }

    fn spawn_configured(
        interface: String,
        filter: String,
        count: usize,
        timeout_ms: u64,
        snaplen: i32,
        monitor: bool,
    ) -> Result<Self, String> {
        live::validate_limits(count, timeout_ms)?;
        if !(1..=65535).contains(&snaplen) {
            return Err("Invalid snapshot length".into());
        }

        if !crate::wireless::valid_name(&interface)
            || filter.len() > 1024
            || filter.contains(char::from(0))
        {
            return Err("Invalid capture parameters".into());
        }

        Self::spawn_worker(move |cancel| {
            live::capture_configured(
                &interface, &filter, count, timeout_ms, cancel, snaplen, monitor,
            )
        })
    }

    fn spawn_worker(
        operation: impl FnOnce(&AtomicBool) -> Result<LiveCaptureResult, String> + Send + 'static,
    ) -> Result<Self, String> {
        let cancel = Arc::new(AtomicBool::new(false));

        let worker_cancel = Arc::clone(&cancel);

        let (sender, receiver) = mpsc::sync_channel(1);

        let worker = thread::Builder::new()
            .name("rscapy-capture".into())
            .spawn(move || {
                let result = operation(&worker_cancel);

                let _ = sender.send(result);
            })
            .map_err(|error| error.to_string())?;

        Ok(Self {
            cancel,
            receiver,
            worker: Some(worker),
            result: None,
            collected: false,
        })
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub fn poll(&mut self) -> CaptureJobStatus {
        if self.collected {
            return CaptureJobStatus::Collected;
        }

        if self.result.is_none() {
            match self.receiver.try_recv() {
                Ok(result) => {
                    self.result = Some(result);
                }

                Err(TryRecvError::Disconnected) => {
                    self.result = Some(Err("Capture worker disconnected".into()));
                }

                Err(TryRecvError::Empty) => {}
            }
        }

        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
            && let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            self.result = Some(Err("Capture worker panicked".into()));
        }

        match &self.result {
            Some(Ok(_)) => CaptureJobStatus::Completed,

            Some(Err(_)) => CaptureJobStatus::Failed,

            None if self.cancel.load(Ordering::Acquire) => CaptureJobStatus::Cancelling,

            None => CaptureJobStatus::Running,
        }
    }

    pub fn collect(&mut self) -> Result<Option<LiveCaptureResult>, String> {
        self.poll();

        if self.collected {
            return Err("Capture result already collected".into());
        }

        match self.result.take() {
            Some(result) => {
                self.collected = true;

                result.map(Some)
            }

            None => Ok(None),
        }
    }
}

impl Drop for CaptureJob {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn replay(
    input: CaptureCollection,
    interval_ms: u64,
    cancel: &AtomicBool,
    mut sleep: impl FnMut(Duration),
) -> Result<LiveCaptureResult, String> {
    const POLL_MS: u64 = 5;

    for completed in 0..input.len() {
        let mut remaining = interval_ms;
        loop {
            if cancel.load(Ordering::Acquire) {
                // Only cancellation needs a new collection; normal completion reuses the input.
                let mut capture = CaptureCollection::default();
                for index in 0..completed {
                    capture.push_from(&input, index)?;
                }
                return Ok(LiveCaptureResult {
                    capture,
                    end: live::CaptureEnd::Cancelled,
                });
            }
            if remaining == 0 {
                break;
            }
            let step = remaining.min(POLL_MS);
            sleep(Duration::from_millis(step));
            remaining -= step;
        }
    }

    Ok(LiveCaptureResult {
        capture: input,
        end: live::CaptureEnd::CountReached,
    })
}

#[derive(Default)]
pub struct CaptureJobs {
    active: Option<CaptureJob>,
}

impl CaptureJobs {
    pub fn start(
        &mut self,
        interface: String,
        filter: String,
        count: usize,
        timeout_ms: u64,
    ) -> Result<(), String> {
        self.start_configured(interface, filter, count, timeout_ms, 65535, false)
    }

    pub fn start_configured(
        &mut self,
        interface: String,
        filter: String,
        count: usize,
        timeout_ms: u64,
        snaplen: i32,
        monitor: bool,
    ) -> Result<(), String> {
        if self.active.is_some() {
            return Err("Collect or finish the existing capture first".into());
        }

        self.active = Some(CaptureJob::spawn_configured(
            interface, filter, count, timeout_ms, snaplen, monitor,
        )?);

        Ok(())
    }

    /// Replay in memory, waiting before each record (including the first).
    /// Both the interval and total requested delay must fit within `MAX_TIMEOUT_MS`.
    /// Zero skips the delay. Cancellation leaves the completed prefix for collection.
    pub fn start_replay(
        &mut self,
        input: CaptureCollection,
        interval_ms: u64,
    ) -> Result<(), String> {
        if self.active.is_some() {
            return Err("Collect or finish the existing capture first".into());
        }

        if interval_ms > live::MAX_TIMEOUT_MS
            || interval_ms
                .checked_mul(input.len() as u64)
                .is_none_or(|total| total > live::MAX_TIMEOUT_MS)
        {
            return Err(format!(
                "Replay interval and total delay must not exceed {} ms",
                live::MAX_TIMEOUT_MS
            ));
        }

        self.active = Some(CaptureJob::spawn_worker(move |cancel| {
            replay(input, interval_ms, cancel, thread::sleep)
        })?);
        Ok(())
    }

    pub fn status(&mut self) -> String {
        match self.active.as_mut() {
            Some(job) => {
                format!("{:?}", job.poll())
            }

            None => "Idle".into(),
        }
    }

    pub fn cancel(&self) -> bool {
        if let Some(job) = &self.active {
            job.cancel();

            true
        } else {
            false
        }
    }

    pub fn collect(&mut self) -> Result<Option<CaptureCollection>, String> {
        let job = self.active.as_mut().ok_or("No capture job")?;

        match job.collect() {
            Ok(Some(result)) => {
                self.active = None;

                Ok(Some(result.capture))
            }

            Ok(None) => Ok(None),

            Err(error) => {
                self.active = None;

                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::live::CaptureEnd;
    use crate::reader::CaptureRecord;
    use std::time::Instant;

    fn wait(job: &mut CaptureJob) -> CaptureJobStatus {
        let start = Instant::now();

        loop {
            let status = job.poll();

            if matches!(
                status,
                CaptureJobStatus::Completed | CaptureJobStatus::Failed
            ) {
                return status;
            }

            assert!(
                start.elapsed() < Duration::from_secs(5),
                "Worker test timed out"
            );

            thread::sleep(Duration::from_millis(1));
        }
    }

    fn batch() -> CaptureCollection {
        let mut input = CaptureCollection::default();
        for id in [2_u8, 1] {
            input
                .push(CaptureRecord {
                    seconds: i64::from(id),
                    microseconds: 999_999,
                    original_length: 64,
                    captured_length: 2,
                    link_type: 101,
                    data: vec![id, 0xff],
                })
                .unwrap();
        }
        input
    }

    #[test]
    fn cancelled_prefix_retains_interface() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input.pcapng");
        let mut writer = crate::ngwriter::PcapNgWriter::new(Vec::new()).unwrap();
        for _ in 0..2 {
            writer.add_interface(1, 65535).unwrap();
        }
        writer.packet(1, 123, 60, &[42; 60]).unwrap();
        writer.packet(0, 456, 60, &[7; 60]).unwrap();
        std::fs::write(&path, writer.finish().unwrap()).unwrap();
        let cancel = AtomicBool::new(false);
        let mut waits = 0;
        let result = replay(CaptureCollection::read(&path).unwrap(), 1, &cancel, |_| {
            waits += 1;
            if waits == 2 {
                cancel.store(true, Ordering::Release);
            }
        })
        .unwrap();
        assert_eq!(result.end, CaptureEnd::Cancelled);
        assert_eq!(result.capture.len(), 1);
        assert_eq!(result.capture.records()[0].data, [42; 60]);
        let expected = CaptureCollection::read_prefix(&path, 1).unwrap();
        let encode = |capture: &CaptureCollection| {
            let mut out = Vec::new();
            capture
                .write_pcapng_to(&mut out, &Default::default())
                .unwrap();
            out
        };
        assert_eq!(encode(&result.capture), encode(&expected));
    }

    #[test]
    fn wireless_cancellation_preserves_prefix_across_capture_formats() {
        let dir = tempfile::tempdir().unwrap();
        for link_type in [105, 127] {
            for ext in ["pcap", "pcapng"] {
                let mut input = CaptureCollection::default();
                for record in batch().records() {
                    input
                        .push(CaptureRecord {
                            link_type,
                            ..record.clone()
                        })
                        .unwrap();
                }
                let save = |capture: &CaptureCollection, name: &str| {
                    let path = dir.path().join(format!("{link_type}-{name}.{ext}"));
                    if ext == "pcap" {
                        capture.write_pcap(&path)
                    } else {
                        capture.write_pcapng(&path)
                    }
                    .unwrap();
                    CaptureCollection::read(&path).unwrap()
                };
                let cancel = AtomicBool::new(false);
                let mut waits = 0;
                let result = replay(save(&input, "input"), 1, &cancel, |_| {
                    waits += 1;
                    if waits == 2 {
                        cancel.store(true, Ordering::Release);
                    }
                })
                .unwrap();
                assert_eq!(result.end, CaptureEnd::Cancelled);
                let prefix = save(&result.capture, "prefix");
                assert_eq!(prefix.len(), 1);
                let first = &prefix.records()[0];
                assert_eq!(
                    (first.link_type, first.seconds, first.microseconds),
                    (link_type, 2, 999_999)
                );
                assert_eq!((first.captured_length, first.original_length), (2, 64));
                assert_eq!(first.data, [2, 0xff]);
            }
        }
    }

    #[test]
    fn empty_replay_completes_and_can_only_be_collected_once() {
        let mut jobs = CaptureJobs::default();
        jobs.start_replay(CaptureCollection::default(), live::MAX_TIMEOUT_MS)
            .unwrap();
        assert_eq!(
            wait(jobs.active.as_mut().unwrap()),
            CaptureJobStatus::Completed
        );
        assert!(jobs.collect().unwrap().unwrap().is_empty());
        assert_eq!(jobs.collect().unwrap_err(), "No capture job");
        assert_eq!(jobs.status(), "Idle");
    }

    #[test]
    fn zero_delay_replay_preserves_order_and_metadata() {
        let mut jobs = CaptureJobs::default();
        jobs.start_replay(batch(), 0).unwrap();
        assert_eq!(
            wait(jobs.active.as_mut().unwrap()),
            CaptureJobStatus::Completed
        );
        let output = jobs.collect().unwrap().unwrap();
        assert_eq!(output.len(), 2);
        assert_eq!(output.bytes(), 4);
        for (record, id) in output.records().iter().zip([2_u8, 1]) {
            assert_eq!(record.data, [id, 0xff]);
            assert_eq!(record.seconds, i64::from(id));
            assert_eq!(record.microseconds, 999_999);
            assert_eq!(record.original_length, 64);
            assert_eq!(record.captured_length, 2);
            assert_eq!(record.link_type, 101);
        }
    }

    #[test]
    fn cancellation_during_second_wait_returns_only_first_record() {
        let cancel = AtomicBool::new(false);
        let mut elapsed = Duration::ZERO;
        let result = replay(batch(), 13, &cancel, |step| {
            assert!(step > Duration::ZERO && step <= Duration::from_millis(5));
            elapsed += step;
            if elapsed > Duration::from_millis(13) {
                cancel.store(true, Ordering::Release);
            }
        })
        .unwrap();
        assert!(elapsed <= Duration::from_millis(18));
        assert_eq!(result.end, CaptureEnd::Cancelled);
        assert_eq!(result.capture.len(), 1);
        assert_eq!(result.capture.bytes(), 2);
        assert_eq!(result.capture.records()[0].data, [2, 0xff]);
    }

    #[test]
    fn replay_checks_cancellation_before_first_record_even_at_zero_delay() {
        let result = replay(batch(), 0, &AtomicBool::new(true), |_| {
            panic!("unexpected sleep")
        })
        .unwrap();
        assert_eq!(result.end, CaptureEnd::Cancelled);
        assert!(result.capture.is_empty());
    }

    #[test]
    fn replay_rejects_excess_delays_without_occupying_slot() {
        let mut jobs = CaptureJobs::default();
        assert!(
            jobs.start_replay(CaptureCollection::default(), live::MAX_TIMEOUT_MS + 1)
                .is_err()
        );
        assert!(
            jobs.start_replay(batch(), live::MAX_TIMEOUT_MS / 2 + 1)
                .is_err()
        );
        assert!(jobs.start_replay(batch(), u64::MAX).is_err());
        assert_eq!(jobs.status(), "Idle");
        jobs.start_replay(batch(), live::MAX_TIMEOUT_MS / 2)
            .unwrap();
        assert!(jobs.cancel());
        assert_eq!(
            wait(jobs.active.as_mut().unwrap()),
            CaptureJobStatus::Completed
        );
        assert!(jobs.collect().unwrap().is_some());
    }

    #[test]
    fn replay_holds_slot_until_collected() {
        let mut jobs = CaptureJobs::default();
        jobs.start_replay(batch(), 0).unwrap();
        assert!(jobs.start_replay(CaptureCollection::default(), 0).is_err());
        assert_eq!(
            wait(jobs.active.as_mut().unwrap()),
            CaptureJobStatus::Completed
        );
        assert!(jobs.start_replay(CaptureCollection::default(), 0).is_err());
        assert_eq!(jobs.collect().unwrap().unwrap().len(), 2);
        jobs.start_replay(CaptureCollection::default(), 0).unwrap();
        assert_eq!(
            wait(jobs.active.as_mut().unwrap()),
            CaptureJobStatus::Completed
        );
        assert!(jobs.collect().unwrap().unwrap().is_empty());
    }

    #[test]
    fn background_worker_completes() {
        let mut job = CaptureJob::spawn_worker(|_| {
            Ok(LiveCaptureResult {
                capture: CaptureCollection::default(),
                end: CaptureEnd::Timeout,
            })
        })
        .unwrap();

        assert_eq!(wait(&mut job), CaptureJobStatus::Completed);

        assert!(job.collect().unwrap().is_some());
    }

    #[test]
    fn cancellation_reaches_worker() {
        let mut job = CaptureJob::spawn_worker(|cancel| {
            let deadline = Instant::now() + Duration::from_secs(5);

            while !cancel.load(Ordering::Acquire) {
                if Instant::now() >= deadline {
                    return Err("Cancellation timed out".into());
                }

                thread::sleep(Duration::from_millis(1));
            }

            Ok(LiveCaptureResult {
                capture: CaptureCollection::default(),
                end: CaptureEnd::Cancelled,
            })
        })
        .unwrap();

        job.cancel();

        assert_eq!(wait(&mut job), CaptureJobStatus::Completed);

        assert_eq!(job.collect().unwrap().unwrap().end, CaptureEnd::Cancelled);
    }

    #[test]
    fn result_is_consumed_once() {
        let mut job = CaptureJob::spawn_worker(|_| {
            Ok(LiveCaptureResult {
                capture: CaptureCollection::default(),
                end: CaptureEnd::Timeout,
            })
        })
        .unwrap();

        wait(&mut job);

        assert!(job.collect().unwrap().is_some());

        assert_eq!(job.poll(), CaptureJobStatus::Collected);

        assert!(job.collect().is_err());
    }

    #[test]
    fn worker_error_is_preserved() {
        let mut job = CaptureJob::spawn_worker(|_| Err("Offline worker error".into())).unwrap();

        assert_eq!(wait(&mut job), CaptureJobStatus::Failed);

        assert!(job.collect().is_err());
    }

    #[test]
    fn configured_job_rejects_invalid_snaplen_without_a_worker() {
        let mut jobs = CaptureJobs::default();
        for snaplen in [0, 65536] {
            assert!(
                jobs.start_configured("synthetic".into(), String::new(), 1, 1, snaplen, true)
                    .is_err()
            );
            assert_eq!(jobs.status(), "Idle");
        }
    }

    #[test]
    fn invalid_limits_fail_before_capture() {
        assert!(CaptureJob::spawn("lo".into(), String::new(), 0, 100,).is_err());
    }

    #[test]
    fn invalid_interface_fails_before_capture() {
        assert!(CaptureJob::spawn("any".into(), String::new(), 1, 100,).is_err());
    }

    #[test]
    fn empty_manager_is_idle() {
        let mut jobs = CaptureJobs::default();

        assert_eq!(jobs.status(), "Idle");

        assert!(!jobs.cancel());

        assert!(jobs.collect().is_err());
    }
}
