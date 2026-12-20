use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread::{self, JoinHandle},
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
        live::validate_limits(count, timeout_ms)?;

        if interface.is_empty()
            || interface.len() > 15
            || matches!(interface.as_str(), "any" | "." | "..")
            || !interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 45 | 46 | 95))
            || filter.len() > 1024
            || filter.contains(char::from(0))
        {
            return Err("Invalid capture parameters".into());
        }

        Self::spawn_worker(move |cancel| {
            live::capture(&interface, &filter, count, timeout_ms, cancel)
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
        if self.active.is_some() {
            return Err("Collect or finish the existing capture first".into());
        }

        self.active = Some(CaptureJob::spawn(interface, filter, count, timeout_ms)?);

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
    use std::time::{Duration, Instant};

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
