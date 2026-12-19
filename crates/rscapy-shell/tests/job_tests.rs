use rscapy_shell::jobs::{JobManager, JobState};

#[test]
fn job_lifecycle() {
    let mut jobs = JobManager::default();

    let id = jobs.create("example".into()).unwrap();

    jobs.transition(id, JobState::Running).unwrap();
    jobs.transition(id, JobState::Completed).unwrap();

    assert_eq!(jobs.get(id).unwrap().state, JobState::Completed,);

    jobs.prune_finished();

    assert!(jobs.get(id).is_none());
}

#[test]
fn invalid_job_transition() {
    let mut jobs = JobManager::default();

    let id = jobs.create("example".into()).unwrap();

    assert!(jobs.transition(id, JobState::Completed).is_err());
}
