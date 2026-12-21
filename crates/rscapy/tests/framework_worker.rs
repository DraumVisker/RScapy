use std::sync::mpsc;
use std::time::{Duration, Instant};

use rscapy::engine::worker::{Worker, WorkerResult};
use rscapy::prelude::{Catalog, Framework, FrameworkWorkerExt};

const TIMEOUT: Duration = Duration::from_secs(5);

fn configured(limit: usize) -> Framework {
    let mut catalog = Catalog::standard().unwrap();
    catalog.limits.max_layers = limit;
    Framework::new(catalog).unwrap()
}

fn limit() -> usize {
    Catalog::current().unwrap().limits.max_layers
}

fn outcome<T: Send + 'static>(worker: Worker<T>) -> WorkerResult<T> {
    let start = Instant::now();
    loop {
        match worker.poll() {
            WorkerResult::Pending => {
                assert!(start.elapsed() < TIMEOUT, "worker did not finish");
                std::thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

#[test]
fn concurrent_workers_use_explicit_snapshots_without_changing_parent() {
    let original = limit();
    configured(11).run(|| {
        let spawn = |layers| {
            let (ready, started) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let worker = configured(layers)
                .spawn_worker(move |_| {
                    ready.send(limit()).unwrap();
                    resume.recv_timeout(TIMEOUT).unwrap();
                    Ok(Framework::current()?.catalog().limits.max_layers)
                })
                .unwrap();
            (worker, started, release)
        };
        let (first, a, release_a) = spawn(12);
        let (second, b, release_b) = spawn(13);
        assert_eq!(a.recv_timeout(TIMEOUT).unwrap(), 12);
        assert_eq!(b.recv_timeout(TIMEOUT).unwrap(), 13);
        assert_eq!(limit(), 11);
        release_a.send(()).unwrap();
        assert!(matches!(outcome(first), WorkerResult::Finished(Ok(12))));
        release_b.send(()).unwrap();
        assert!(matches!(outcome(second), WorkerResult::Finished(Ok(13))));
        assert_eq!(limit(), 11);
    });
    assert_eq!(limit(), original);
}

#[test]
fn task_errors_are_preserved() {
    let worker = configured(17)
        .spawn_worker::<()>(|_| Err(format!("limit: {}", limit())))
        .unwrap();
    assert!(matches!(outcome(worker), WorkerResult::Finished(Err(e)) if e == "limit: 17"));
}

#[test]
fn cancellation_reaches_the_running_task() {
    let (ready, started) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let worker = configured(19)
        .spawn_worker(move |token| {
            ready.send(token.is_cancelled()).unwrap();
            resume.recv_timeout(TIMEOUT).unwrap();
            Ok((token.is_cancelled(), limit()))
        })
        .unwrap();
    assert!(!started.recv_timeout(TIMEOUT).unwrap());
    worker.cancel();
    release.send(()).unwrap();
    assert!(matches!(
        outcome(worker),
        WorkerResult::Finished(Ok((true, 19)))
    ));
}

#[cfg(panic = "unwind")]
#[test]
fn nested_unwind_restores_worker_scope() {
    let worker = configured(21)
        .spawn_worker(|_| {
            let result = std::panic::catch_unwind(|| {
                configured(22).run(|| std::panic::panic_any(limit()));
            });
            assert_eq!(result.unwrap_err().downcast_ref::<usize>(), Some(&22));
            Ok(limit())
        })
        .unwrap();
    assert!(matches!(outcome(worker), WorkerResult::Finished(Ok(21))));
}

#[cfg(panic = "unwind")]
#[test]
fn uncaught_task_panic_disconnects_without_disturbing_parent() {
    configured(23).run(|| {
        let worker = configured(24)
            .spawn_worker::<()>(|_| panic!("task failed"))
            .unwrap();
        assert!(matches!(outcome(worker), WorkerResult::Disconnected));
        assert_eq!(limit(), 23);
    });
}
