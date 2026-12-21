//! Explicit framework handoff to engine workers.

use rscapy_engine::worker::{CancellationToken, Worker};
use rscapy_packet::standard::framework::Framework;

/// Runs worker tasks with a chosen [`Framework`] snapshot.
pub trait FrameworkWorkerExt {
    /// Installs this snapshot for the synchronous task on the worker thread,
    /// independent of the caller's active scope. Cancellation is cooperative:
    /// the task must check its token. Spawn errors are returned immediately;
    /// task results and disconnects are reported by the engine [`Worker`].
    fn spawn_worker<T: Send + 'static>(
        &self,
        task: impl FnOnce(CancellationToken) -> Result<T, String> + Send + 'static,
    ) -> std::io::Result<Worker<T>>;
}

impl FrameworkWorkerExt for Framework {
    fn spawn_worker<T: Send + 'static>(
        &self,
        task: impl FnOnce(CancellationToken) -> Result<T, String> + Send + 'static,
    ) -> std::io::Result<Worker<T>> {
        let framework = self.clone();
        Worker::spawn(move |token| framework.run(|| task(token)))
    }
}
