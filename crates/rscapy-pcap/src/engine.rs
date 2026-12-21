//! Bounded ownership of independent continuous captures.

use std::{collections::BTreeMap, fmt, path::PathBuf};

use crate::continuous::{
    CaptureConfig, CapturePolicy, CaptureSource, CaptureStatistics, ContinuousCapture,
};

/// Monotonically increasing within one engine, starting at 1.
pub type JobId = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    InvalidCapacity,
    InvalidConfig(String),
    InvalidPolicy(String),
    CapacityReached(usize),
    OutputInUse(PathBuf),
    IdExhausted,
    UnknownJob(JobId),
    Start(String),
    Job { id: JobId, message: String },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => f.write_str("capture capacity must be positive"),
            Self::InvalidConfig(e) => write!(f, "invalid capture configuration: {e}"),
            Self::InvalidPolicy(e) => write!(f, "invalid capture policy: {e}"),
            Self::CapacityReached(limit) => {
                write!(f, "capture limit of {limit} reached; join a job first")
            }
            Self::OutputInUse(path) => {
                write!(f, "capture output already assigned: {}", path.display())
            }
            Self::IdExhausted => f.write_str("capture job IDs exhausted"),
            Self::UnknownJob(id) => write!(f, "unknown capture job {id}"),
            Self::Start(e) => write!(f, "could not start capture: {e}"),
            Self::Job { id, message } => write!(f, "capture job {id}: {message}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// Validated, reusable settings. Validation does not open a device or compile BPF.
#[derive(Debug, Clone)]
pub struct CaptureProfile {
    config: CaptureConfig,
    policy: CapturePolicy,
}

impl CaptureProfile {
    pub fn new(config: CaptureConfig, policy: CapturePolicy) -> Result<Self, EngineError> {
        config.validate().map_err(EngineError::InvalidConfig)?;
        policy.validate().map_err(EngineError::InvalidPolicy)?;
        Ok(Self { config, policy })
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    pub fn policy(&self) -> &CapturePolicy {
        &self.policy
    }

    /// Reuse the interface, filter and policy with a fresh archive destination.
    pub fn with_output(&self, output: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let config = CaptureConfig {
            output: output.into(),
            ..self.config.clone()
        };
        Self::new(config, self.policy.clone())
    }
}

/// Finished jobs occupy slots until joined. Dropping the engine signals all
/// jobs before waiting for their workers to finish and flush their archives.
pub struct CaptureEngine {
    capacity: usize,
    last_id: JobId,
    jobs: BTreeMap<JobId, ContinuousCapture>,
}

impl CaptureEngine {
    pub fn new(capacity: usize) -> Result<Self, EngineError> {
        if capacity == 0 {
            return Err(EngineError::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            last_id: 0,
            jobs: BTreeMap::new(),
        })
    }

    /// IDs in start order, including finished jobs not yet joined.
    pub fn ids(&self) -> impl ExactSizeIterator<Item = JobId> + '_ {
        self.jobs.keys().copied()
    }

    /// Start a non-promiscuous capture. Device and archive startup are asynchronous;
    /// inspect `status` or `join` for worker errors.
    pub fn start(&mut self, profile: &CaptureProfile) -> Result<JobId, EngineError> {
        self.launch(profile, ContinuousCapture::start_with)
    }

    /// Custom sources must poll promptly and handle their own filtering.
    /// The profile's BPF filter must be empty.
    pub fn start_from_source(
        &mut self,
        profile: &CaptureProfile,
        source: impl CaptureSource + 'static,
    ) -> Result<JobId, EngineError> {
        self.launch(profile, |config, policy| {
            ContinuousCapture::from_source(config, policy, source)
        })
    }

    fn launch(
        &mut self,
        profile: &CaptureProfile,
        spawn: impl FnOnce(CaptureConfig, CapturePolicy) -> Result<ContinuousCapture, String>,
    ) -> Result<JobId, EngineError> {
        if self.jobs.len() >= self.capacity {
            return Err(EngineError::CapacityReached(self.capacity));
        }
        if self
            .jobs
            .values()
            .any(|job| job.config().output == profile.config.output)
        {
            return Err(EngineError::OutputInUse(profile.config.output.clone()));
        }
        let id = self
            .last_id
            .checked_add(1)
            .ok_or(EngineError::IdExhausted)?;
        let job =
            spawn(profile.config.clone(), profile.policy.clone()).map_err(EngineError::Start)?;
        self.jobs.insert(id, job);
        self.last_id = id;
        Ok(id)
    }

    pub fn status(&self, id: JobId) -> Result<CaptureStatistics, EngineError> {
        self.jobs
            .get(&id)
            .ok_or(EngineError::UnknownJob(id))?
            .statistics()
            .map_err(|message| EngineError::Job { id, message })
    }

    /// Request cooperative cancellation without waiting. Safe to repeat before join.
    pub fn stop(&self, id: JobId) -> Result<(), EngineError> {
        self.jobs
            .get(&id)
            .ok_or(EngineError::UnknownJob(id))?
            .stop();
        Ok(())
    }

    pub fn stop_all(&self) {
        for job in self.jobs.values() {
            job.stop();
        }
    }

    /// Wait for completion without requesting cancellation. The ID is retired
    /// even if the worker fails. Stop indefinite captures before joining them.
    pub fn join(&mut self, id: JobId) -> Result<CaptureStatistics, EngineError> {
        let mut job = self.jobs.remove(&id).ok_or(EngineError::UnknownJob(id))?;
        job.join()
            .map_err(|message| EngineError::Job { id, message })
    }
}

impl Drop for CaptureEngine {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        continuous::{CaptureEvent, CaptureState},
        reader::CaptureRecord,
    };
    use std::{path::Path, sync::mpsc, time::Duration};

    fn profile(dir: &Path) -> CaptureProfile {
        CaptureProfile::new(
            CaptureConfig {
                interface: "synthetic0".into(),
                filter: String::new(),
                output: dir.join("first.pcapng"),
            },
            CapturePolicy::default(),
        )
        .unwrap()
    }

    struct Source(fn() -> Result<CaptureEvent, String>);

    impl CaptureSource for Source {
        fn link_type(&self) -> i32 {
            1
        }
        fn poll(&mut self) -> Result<CaptureEvent, String> {
            (self.0)()
        }
    }

    #[test]
    fn validates_before_start() {
        let dir = tempfile::tempdir().unwrap();
        let p = profile(dir.path());
        assert!(matches!(
            CaptureEngine::new(0),
            Err(EngineError::InvalidCapacity)
        ));
        assert!(matches!(
            p.with_output("bad.txt"),
            Err(EngineError::InvalidConfig(_))
        ));
        let mut policy = p.policy().clone();
        policy.queue_capacity = 0;
        assert!(matches!(
            CaptureProfile::new(p.config().clone(), policy),
            Err(EngineError::InvalidPolicy(_))
        ));
        let mut config = p.config().clone();
        config.filter = "tcp".into();
        let filtered = CaptureProfile::new(config, p.policy().clone()).unwrap();
        let mut engine = CaptureEngine::new(1).unwrap();
        assert!(matches!(
            engine.start_from_source(&filtered, Source(|| Ok(CaptureEvent::End))),
            Err(EngineError::Start(_))
        ));
        assert_eq!(engine.ids().len(), 0);
        assert!(!p.config().output.exists());
    }

    #[test]
    fn independent_jobs_and_bounded_slots() {
        let dir = tempfile::tempdir().unwrap();
        let p = profile(dir.path());
        let other = p.with_output(dir.path().join("second.pcapng")).unwrap();
        let mut engine = CaptureEngine::new(2).unwrap();
        let idle = || Source(|| Ok(CaptureEvent::Idle));
        let a = engine.start_from_source(&p, idle()).unwrap();
        assert!(matches!(
            engine.start_from_source(&p, idle()),
            Err(EngineError::OutputInUse(_))
        ));
        let b = engine.start_from_source(&other, idle()).unwrap();
        assert_eq!(engine.ids().collect::<Vec<_>>(), [a, b]);
        engine.stop(a).unwrap();
        engine.stop(a).unwrap();
        assert!(matches!(
            engine.start_from_source(&p, idle()),
            Err(EngineError::CapacityReached(2))
        ));
        assert_eq!(engine.join(a).unwrap().state, CaptureState::Completed);
        assert!(matches!(
            engine.status(b).unwrap().state,
            CaptureState::Starting | CaptureState::Running
        ));
        assert_eq!(engine.stop(a), Err(EngineError::UnknownJob(a)));
        assert!(matches!(engine.join(a), Err(EngineError::UnknownJob(_))));
        engine.stop_all();
        engine.join(b).unwrap();
    }

    #[test]
    fn failure_releases_slot_and_policy_limits_next_job() {
        let dir = tempfile::tempdir().unwrap();
        let p = profile(dir.path());
        let mut engine = CaptureEngine::new(1).unwrap();
        let a = engine
            .start_from_source(&p, Source(|| Err("synthetic failure".into())))
            .unwrap();
        assert_eq!(
            engine.join(a).unwrap_err(),
            EngineError::Job {
                id: a,
                message: "synthetic failure".into()
            }
        );
        let mut policy = p.policy().clone();
        policy.max_packets = Some(2);
        let limited = CaptureProfile::new(
            p.with_output(dir.path().join("limited.pcapng"))
                .unwrap()
                .config,
            policy,
        )
        .unwrap();
        let b = engine
            .start_from_source(
                &limited,
                Source(|| {
                    Ok(CaptureEvent::Record(CaptureRecord {
                        seconds: 1,
                        microseconds: 0,
                        captured_length: 1,
                        original_length: 1,
                        link_type: 1,
                        data: vec![1],
                    }))
                }),
            )
            .unwrap();
        assert!(b > a);
        let stats = engine.join(b).unwrap();
        assert_eq!((stats.packets, stats.saved_packets), (2, 2));
        assert_eq!(engine.ids().len(), 0);
    }

    #[test]
    fn drop_waits_for_source_release() {
        struct Idle(mpsc::Sender<()>);
        impl CaptureSource for Idle {
            fn link_type(&self) -> i32 {
                1
            }
            fn poll(&mut self) -> Result<CaptureEvent, String> {
                let _ = self.0.send(());
                Ok(CaptureEvent::Idle)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::channel();
        let mut engine = CaptureEngine::new(1).unwrap();
        engine
            .start_from_source(&profile(dir.path()), Idle(tx))
            .unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(engine);
        while rx.try_recv().is_ok() {}
        assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }
}
