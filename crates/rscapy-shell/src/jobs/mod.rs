use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug)]
pub struct Job {
    pub id: u64,
    pub name: String,
    pub state: JobState,
    pub created: Instant,
    pub started: Option<Instant>,
    pub finished: Option<Instant>,
}

impl Job {
    pub fn elapsed(&self) -> Duration {
        let start = self.started.unwrap_or(self.created);

        self.finished
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(start)
    }
}

#[derive(Debug, Default)]
pub struct JobManager {
    jobs: BTreeMap<u64, Job>,
    next_id: u64,
}

impl JobManager {
    pub const MAX_JOBS: usize = 1024;

    pub fn create(&mut self, name: String) -> Result<u64, String> {
        if name.is_empty() || name.len() > 256 {
            return Err("Invalid job name".into());
        }

        if self.jobs.len() >= Self::MAX_JOBS {
            return Err("Job limit exceeded".into());
        }

        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or("Job identifier overflow")?;

        let id = self.next_id;

        self.jobs.insert(
            id,
            Job {
                id,
                name,
                state: JobState::Pending,
                created: Instant::now(),
                started: None,
                finished: None,
            },
        );

        Ok(id)
    }

    pub fn transition(&mut self, id: u64, state: JobState) -> Result<(), String> {
        let job = self.jobs.get_mut(&id).ok_or("Unknown job")?;

        let valid = matches!(
            (job.state, state),
            (JobState::Pending, JobState::Running)
                | (JobState::Pending, JobState::Cancelled)
                | (JobState::Running, JobState::Completed)
                | (JobState::Running, JobState::Failed)
                | (JobState::Running, JobState::Cancelled)
        );

        if !valid {
            return Err("Invalid job state transition".into());
        }

        job.state = state;

        if state == JobState::Running {
            job.started = Some(Instant::now());
        }

        if matches!(
            state,
            JobState::Completed | JobState::Failed | JobState::Cancelled
        ) {
            job.finished = Some(Instant::now());
        }

        Ok(())
    }

    pub fn get(&self, id: u64) -> Option<&Job> {
        self.jobs.get(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Job> {
        self.jobs.values()
    }

    pub fn prune_finished(&mut self) {
        self.jobs
            .retain(|_, job| matches!(job.state, JobState::Pending | JobState::Running));
    }
}
